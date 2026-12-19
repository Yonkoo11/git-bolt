//! Append-only raw-object evidence store and Git-backed hash collision proof (#185).
//!
//! Two invariants are enforced here and nowhere else:
//! 1. **Evidence is never overwritten, truncated, or deleted.** Every saved object is staged
//!    whole into a private `0600` temp file, synced, and published via atomic non-overwriting
//!    `hard_link`. If an entry already exists at the destination, its exact length and BLAKE3
//!    digest are verified before returning [`SaveOutcome::AlreadySaved`]; damaged destinations
//!    fail closed. Truncated or failed writes leave nothing published on disk.
//! 2. **Only [`prove_files`] / [`prove_saved`] backed by [`GitHasher`] can construct
//!    [`CollisionProof`] and its [`ProofWitness`].** The internal `ObjectHasher` trait is
//!    private to this module (used only by unit tests as a stand-in because no real Git SHA-1
//!    collision is available to the test suite). Nothing outside this module can produce exit
//!    code 4 or `PROOF OF A HASH COLLISION`.

use crate::canonical::{B3Digest, sanitize_for_tty, sanitize_multiline_stderr as sanitize_single_line};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{TempFileGuard, create_unique_temp_file, ensure_private_dir, open_bounded_regular_file_opt, refuse_symlink, sync_dir};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, StoreErrorKind, TempDirGuard, resolve_real_git, scrubbed_git_cmd};
use crate::hex::{decode_lower_hex, to_hex};
use crate::notebook::Notebook;
use blake3_servil_core::{Mode, convenience, convenience::Hasher, initialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;

pub(crate) const MAX_WATCH_NOTE_BYTES: u64 = 64 * 1024;
const MAX_GIT_DIAG_BYTES: u64 = 64 * 1024;
const STREAM_BUF_BYTES: usize = 64 * 1024;

fn raw_b3_hasher() -> Hasher {
    initialize();
    Hasher::new(Mode::Plain, None)
}

fn raw_b3_hash(bytes: &[u8]) -> B3Digest {
    initialize();
    *convenience::hash_with(Mode::Plain, bytes).as_bytes()
}

/// Zero-sized token proving that [`prove_files`] verified two distinct Git objects hashing to
/// one Git ID in a single call. Its private field makes `FailureKind::CollisionProof`
/// impossible to construct anywhere outside this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofWitness(());

/// Zero-sized token proving that Git's built-in SHA-1 collision detector refused to hash an
/// object inside [`prove_files`]. Private field restricts construction to this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectorWitness(());

/// Derive the evidence directory beside a Notebook path:
/// `<notebook>/evidence` for a sharded directory Notebook, or `<file>.evidence` for a
/// single-file Notebook.
pub fn evidence_dir_for_notebook(notebook_path: &Path) -> PathBuf {
    if Notebook::is_single_file_path(notebook_path) {
        let mut s = OsString::from(notebook_path.as_os_str());
        s.push(".evidence");
        PathBuf::from(s)
    } else {
        notebook_path.join("evidence")
    }
}

/// One raw Git object file recorded in the evidence directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedObject {
    pub path: PathBuf,
    pub oid: GitOid,
    pub kind: ObjKind,
    pub raw_blake3: B3Digest,
}

/// Result of saving an immutable evidence or watch file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveOutcome<T> {
    /// A new file was written and linked into place.
    Saved(T),
    /// An identical regular file already existed, verified byte-length & BLAKE3 match.
    AlreadySaved(T),
}

impl<T> SaveOutcome<T> {
    pub fn is_new(&self) -> bool {
        matches!(self, Self::Saved(_))
    }

    pub fn into_inner(self) -> T {
        match self {
            Self::Saved(v) | Self::AlreadySaved(v) => v,
        }
    }

    pub fn as_ref(&self) -> &T {
        match self {
            Self::Saved(v) | Self::AlreadySaved(v) => v,
        }
    }
}

/// Failure saving a raw object into the evidence directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveError {
    /// The object exceeded the size limit and was not saved or truncated.
    TooLarge { limit: u64 },
    /// Filesystem, framing, digest-mismatch, or symlink rejection while writing evidence.
    Io(String),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "object exceeds {limit}-byte evidence size limit (not saved)"),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

/// Snapshot of watched Git IDs and saved raw objects read from one listing of an evidence dir.
///
/// Every key in `objects` is watched; an empty `Vec` means watched without saved raw bytes yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvidenceIndex {
    objects: BTreeMap<GitOid, Vec<SavedObject>>,
}

impl EvidenceIndex {
    /// Load all watched Git IDs and saved raw objects from `evidence_dir`.
    /// Returns an empty index without creating anything when `evidence_dir` does not exist.
    /// Refuses symlinked evidence directories and symlinked recognized entries inside them.
    pub fn load(evidence_dir: &Path) -> Result<Self, String> {
        let meta = match fs::symlink_metadata(evidence_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("stat evidence dir {}: {e}", evidence_dir.display())),
        };
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read symlinked evidence dir {}", evidence_dir.display()));
        }
        if !meta.is_dir() {
            return Err(format!("evidence path {} is not a directory", evidence_dir.display()));
        }

        let mut index = Self::default();
        for entry in fs::read_dir(evidence_dir).map_err(|e| format!("read evidence dir {}: {e}", evidence_dir.display()))? {
            let entry = entry.map_err(|e| format!("read evidence dir entry in {}: {e}", evidence_dir.display()))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Some(parsed) = parse_evidence_filename(&name) else {
                continue;
            };
            let path = entry.path();
            let emeta = fs::symlink_metadata(&path).map_err(|e| format!("stat evidence entry {}: {e}", path.display()))?;
            if emeta.file_type().is_symlink() {
                return Err(format!("refusing symlinked evidence entry {}", path.display()));
            }
            if !emeta.file_type().is_file() {
                return Err(format!("refusing non-regular evidence entry {}", path.display()));
            }
            match parsed {
                ParsedEvidenceName::Object { oid, kind, raw_blake3 } => {
                    index.objects.entry(oid).or_default().push(SavedObject { path, oid, kind, raw_blake3 });
                }
                ParsedEvidenceName::Watch { oid } => {
                    index.objects.entry(oid).or_default();
                }
            }
        }
        for list in index.objects.values_mut() {
            list.sort_by(|a, b| a.path.cmp(&b.path));
        }
        Ok(index)
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn is_watched(&self, oid: &GitOid) -> bool {
        self.objects.contains_key(oid)
    }

    pub fn watched_oids(&self) -> impl ExactSizeIterator<Item = &GitOid> + '_ {
        self.objects.keys()
    }

    pub fn objects_for(&self, oid: &GitOid) -> &[SavedObject] {
        self.objects.get(oid).map_or(&[], Vec::as_slice)
    }
}

enum ParsedEvidenceName {
    Object { oid: GitOid, kind: ObjKind, raw_blake3: B3Digest },
    Watch { oid: GitOid },
}

fn parse_evidence_filename(name: &str) -> Option<ParsedEvidenceName> {
    let mut parts = name.split('-');
    let fmt = ObjectFormat::from_name(parts.next()?)?;
    let oid = GitOid::from_hex(parts.next()?, fmt).ok()?;
    let third = parts.next()?;
    let b3 = decode_lower_hex::<32>(parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    if third == "watch" {
        return Some(ParsedEvidenceName::Watch { oid });
    }
    let kind = ObjKind::from_bytes(third.as_bytes()).ok()?;
    Some(ParsedEvidenceName::Object { oid, kind, raw_blake3: b3 })
}

fn object_filename(oid: GitOid, kind: ObjKind, raw_blake3: &B3Digest) -> String {
    format!("{}-{}-{}-{}", oid.format().as_str(), oid.to_hex(), kind.as_str(), to_hex(raw_blake3))
}

fn watch_filename(oid: GitOid, note_blake3: &B3Digest) -> String {
    format!("{}-{}-watch-{}", oid.format().as_str(), oid.to_hex(), to_hex(note_blake3))
}

fn prepare_evidence_dir(evidence_dir: &Path) -> Result<(), String> {
    refuse_symlink(evidence_dir)?;
    if let Ok(meta) = fs::symlink_metadata(evidence_dir) {
        if !meta.is_dir() {
            return Err(format!("evidence path {} is not a directory", evidence_dir.display()));
        }
    }
    ensure_private_dir(evidence_dir)
}

/// Verify an already-present regular non-symlink file at `path` has exact length `expected_len`
/// and exact plain BLAKE3 digest `expected_b3`. Fails closed on any mismatch or damage.
fn verify_existing_matches(path: &Path, expected_len: u64, expected_b3: &B3Digest, max_bytes: u64) -> Result<(), String> {
    let mut file = open_bounded_regular_file_opt(path, max_bytes, "existing evidence file")?
        .ok_or_else(|| format!("existing evidence file {} vanished", path.display()))?;
    let mut hasher = raw_b3_hasher();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read existing evidence file {}: {e}", path.display())),
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!("existing evidence file {} exceeds {max_bytes}-byte safety limit", path.display()));
        }
        hasher.update(&buf[..n]);
    }
    let actual_b3 = *hasher.finalize().as_bytes();
    if total != expected_len || &actual_b3 != expected_b3 {
        return Err(format!("existing evidence file {} does not match expected digest; refusing to overwrite", path.display()));
    }
    Ok(())
}

/// Atomically link `tmp_path` to `dest` without ever overwriting an existing file.
/// Never falls back to overwriting `rename`. On `AlreadyExists`, verifies the existing file's
/// exact byte length and BLAKE3 digest before reporting `Ok(false)`.
fn place_without_overwrite(
    evidence_dir: &Path,
    tmp_path: &Path,
    dest: &Path,
    expected_len: u64,
    expected_b3: &B3Digest,
    max_bytes: u64,
) -> Result<bool, String> {
    refuse_symlink(dest)?;
    match fs::hard_link(tmp_path, dest) {
        Ok(()) => {
            let _ = sync_dir(evidence_dir);
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            verify_existing_matches(dest, expected_len, expected_b3, max_bytes)?;
            Ok(false)
        }
        Err(e) => Err(format!("link evidence file {}: {e}", dest.display())),
    }
}

/// Staged temp file for two-phase publication: dropped automatically if upstream stream framing
/// (e.g. `cat-file --batch-command` trailing LF or declared length) fails before `publish()`.
struct StagedObject {
    evidence_dir: PathBuf,
    tmp_path: PathBuf,
    _guard: TempFileGuard,
    oid: GitOid,
    kind: ObjKind,
    len: u64,
    raw_blake3: B3Digest,
    max_bytes: u64,
}

impl StagedObject {
    fn publish(self) -> Result<SaveOutcome<SavedObject>, SaveError> {
        let dest = self.evidence_dir.join(object_filename(self.oid, self.kind, &self.raw_blake3));
        let is_new = place_without_overwrite(&self.evidence_dir, &self.tmp_path, &dest, self.len, &self.raw_blake3, self.max_bytes).map_err(SaveError::Io)?;
        let saved = SavedObject { path: dest, oid: self.oid, kind: self.kind, raw_blake3: self.raw_blake3 };
        Ok(if is_new { SaveOutcome::Saved(saved) } else { SaveOutcome::AlreadySaved(saved) })
    }
}

fn stage_object_from_reader<R: Read>(
    evidence_dir: &Path,
    oid: GitOid,
    kind: ObjKind,
    mut reader: R,
    max_bytes: u64,
    expected_len: Option<u64>,
) -> Result<StagedObject, SaveError> {
    if let Some(exp) = expected_len
        && exp > max_bytes
    {
        return Err(SaveError::TooLarge { limit: max_bytes });
    }
    prepare_evidence_dir(evidence_dir).map_err(SaveError::Io)?;
    let (tmp_path, mut tmp_file) = create_unique_temp_file(evidence_dir, "ev", true).map_err(SaveError::Io)?;
    let guard = TempFileGuard(Some(tmp_path.clone()));

    let mut hasher = raw_b3_hasher();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SaveError::Io(format!("read object for evidence: {e}"))),
        };
        let next = total.saturating_add(n as u64);
        if next > max_bytes {
            return Err(SaveError::TooLarge { limit: max_bytes });
        }
        total = next;
        hasher.update(&buf[..n]);
        tmp_file.write_all(&buf[..n]).map_err(|e| SaveError::Io(format!("write temp evidence file {}: {e}", tmp_path.display())))?;
    }
    if let Some(exp) = expected_len
        && total != exp
    {
        return Err(SaveError::Io(format!("truncated object stream: expected {exp} bytes, read {total}")));
    }
    tmp_file.flush().and_then(|()| tmp_file.sync_all()).map_err(|e| SaveError::Io(format!("sync temp evidence file {}: {e}", tmp_path.display())))?;
    drop(tmp_file);

    let raw_blake3 = *hasher.finalize().as_bytes();
    Ok(StagedObject { evidence_dir: evidence_dir.to_path_buf(), tmp_path, _guard: guard, oid, kind, len: total, raw_blake3, max_bytes })
}

/// Save raw Git object bytes into `evidence_dir` without overwriting or truncating.
pub fn save_object_bytes(evidence_dir: &Path, oid: GitOid, kind: ObjKind, bytes: &[u8]) -> Result<SaveOutcome<SavedObject>, SaveError> {
    save_object_from_reader(evidence_dir, oid, kind, Cursor::new(bytes))
}

/// Stream raw Git object bytes into `evidence_dir` with no arbitrary size ceiling
/// (64 KiB streaming buffer, so even multi-gigabyte colliding blobs are preserved).
pub fn save_object_from_reader<R: Read>(evidence_dir: &Path, oid: GitOid, kind: ObjKind, reader: R) -> Result<SaveOutcome<SavedObject>, SaveError> {
    save_object_from_reader_with_limit(evidence_dir, oid, kind, reader, u64::MAX)
}

pub(crate) fn save_object_from_reader_with_limit<R: Read>(
    evidence_dir: &Path,
    oid: GitOid,
    kind: ObjKind,
    reader: R,
    max_bytes: u64,
) -> Result<SaveOutcome<SavedObject>, SaveError> {
    stage_object_from_reader(evidence_dir, oid, kind, reader, max_bytes, None)?.publish()
}

/// Publish a bounded in-memory byte slice into `evidence_dir` without ever overwriting.
fn save_immutable_bytes(
    evidence_dir: &Path,
    stem: &str,
    label: &str,
    bytes: &[u8],
    max_bytes: u64,
    make_name: impl FnOnce(&B3Digest) -> String,
) -> Result<SaveOutcome<PathBuf>, String> {
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes}-byte limit"));
    }
    prepare_evidence_dir(evidence_dir)?;
    let (tmp_path, mut tmp_file) = create_unique_temp_file(evidence_dir, stem, true)?;
    let _guard = TempFileGuard(Some(tmp_path.clone()));
    tmp_file.write_all(bytes).map_err(|e| format!("write {label} {}: {e}", tmp_path.display()))?;
    tmp_file.flush().and_then(|()| tmp_file.sync_all()).map_err(|e| format!("sync {label} {}: {e}", tmp_path.display()))?;
    drop(tmp_file);

    let b3 = raw_b3_hash(bytes);
    let dest = evidence_dir.join(make_name(&b3));
    let is_new = place_without_overwrite(evidence_dir, &tmp_path, &dest, bytes.len() as u64, &b3, max_bytes)?;
    Ok(if is_new { SaveOutcome::Saved(dest) } else { SaveOutcome::AlreadySaved(dest) })
}

/// Record a watch-only entry for `oid` (e.g. when a Notebook shard's conflicting pair is set
/// aside before bytes are in hand, or when an object could not be saved whole).
pub fn save_watch_note(evidence_dir: &Path, oid: GitOid, note: &str) -> Result<SaveOutcome<PathBuf>, String> {
    save_immutable_bytes(evidence_dir, "watch", "watch note", note.as_bytes(), MAX_WATCH_NOTE_BYTES, |b3| watch_filename(oid, b3))
}

/// Sanitize a Notebook file name for inclusion in an `evidence/` snapshot filename.
fn sanitize_snapshot_label(shard_name: &str) -> String {
    let mut out = String::with_capacity(shard_name.len().min(64));
    for c in shard_name.chars() {
        if out.len() >= 64 {
            break;
        }
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() { "notebook".to_owned() } else { trimmed.to_owned() }
}

/// Copy a conflicting Notebook file's raw bytes, unchanged, into `evidence/` without ever
/// overwriting an existing file. Content-addressed by BLAKE3 so repeat snapshots with identical
/// bytes are idempotent and distinct snapshots coexist safely.
pub fn save_notebook_snapshot(evidence_dir: &Path, shard_name: &str, raw: &[u8]) -> Result<SaveOutcome<PathBuf>, String> {
    let label = sanitize_snapshot_label(shard_name);
    save_immutable_bytes(evidence_dir, "notebook", "notebook snapshot", raw, u64::MAX, |b3| format!("notebook-{label}-{}", to_hex(b3)))
}

/// Git version and hash backend summary included in collision proof and detector reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHashInfo {
    pub version: String,
    pub sha1_backend: Option<String>,
    pub sha256_backend: Option<String>,
}

impl GitHashInfo {
    pub fn format_line(&self, format: ObjectFormat) -> String {
        let backend = match format {
            ObjectFormat::Sha1 => self.sha1_backend.as_deref().map(|b| format!("SHA-1: {b}")),
            ObjectFormat::Sha256 => self.sha256_backend.as_deref().map(|b| format!("SHA-256: {b}")),
        };
        match backend {
            Some(b) => format!("{}; {b}", self.version),
            None => self.version.clone(),
        }
    }
}

/// Private hashing outcome used by [`GitHasher`] (and unit-test stand-ins).
#[derive(Clone, Debug, PartialEq, Eq)]
enum HashOutcome {
    Id { oid: GitOid, len: u64, raw_blake3: B3Digest },
    DetectorRefused { stderr: String },
}

/// Private abstraction over `git hash-object`. Keeping this trait private ensures no caller
/// outside this module can inject a fake hasher to construct [`CollisionProof`] or [`ProofWitness`].
trait ObjectHasher {
    fn hash_file(&self, format: ObjectFormat, kind: ObjKind, path: &Path) -> Result<HashOutcome, String>;
    fn git_info(&self) -> GitHashInfo;
}

/// Production hasher backed exclusively by stock `git hash-object --stdin --no-filters --literally`.
/// Always hashes inside a clean, current-user-owned bare temporary repository (lazily cached per
/// [`ObjectFormat`]) so `safe.directory` ownership checks and untrusted `.git/config` files in a
/// target repository can never interfere with exit-4 collision proofs.
pub struct GitHasher {
    real_git: PathBuf,
    sha1_dir: std::sync::OnceLock<TempDirGuard>,
    sha256_dir: std::sync::OnceLock<TempDirGuard>,
}

impl GitHasher {
    pub fn from_system() -> Result<Self, String> {
        Ok(Self::new(resolve_real_git()?))
    }

    pub fn for_repo(repo: &GitRepo) -> Self {
        Self::new(repo.real_git.clone())
    }

    pub(crate) fn new(real_git: PathBuf) -> Self {
        Self { real_git, sha1_dir: std::sync::OnceLock::new(), sha256_dir: std::sync::OnceLock::new() }
    }

    fn clean_git_dir(&self, format: ObjectFormat) -> Result<&Path, String> {
        let slot = match format {
            ObjectFormat::Sha1 => &self.sha1_dir,
            ObjectFormat::Sha256 => &self.sha256_dir,
        };
        if let Some(dir) = slot.get() {
            return Ok(dir.path());
        }
        let tmp = TempDirGuard::create("evidence-hash")?;
        init_bare_temp(&self.real_git, tmp.path(), format)?;
        let _ = slot.set(tmp);
        Ok(slot.get().expect("OnceLock initialized").path())
    }
}

/// True when English (`LC_ALL=C`) `stderr` from `git hash-object` reports Git's SHA1DC detector.
pub fn is_detector_refusal(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower.starts_with("fatal: sha1 collision found with ")
            || lower.starts_with("error: sha-1 appears to be part of a collision attack")
            || lower.starts_with("fatal: sha-1 appears to be part of a collision attack")
            || lower.starts_with("error: sha1 appears to be part of a collision attack")
            || lower.starts_with("fatal: sha1 appears to be part of a collision attack")
    })
}

fn init_bare_temp(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let fmt_arg = format!("--object-format={}", fmt.as_str());
    let out = scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_GLOBAL", null_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["init", "--bare", "--quiet", "--template=", &fmt_arg])
        .output()
        .map_err(|e| format!("git init --bare: {e}"))?;
    if !out.status.success() {
        return Err(format!("git init --bare failed: {}", sanitize_single_line(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(())
}

/// Drain a child pipe up to `limit` retained bytes, then discard any remainder until EOF so the
/// child can never block on a full pipe buffer.
fn drain_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = limit.saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    kept
}

impl ObjectHasher for GitHasher {
    fn hash_file(&self, format: ObjectFormat, kind: ObjKind, path: &Path) -> Result<HashOutcome, String> {
        let mut file =
            open_bounded_regular_file_opt(path, u64::MAX, "evidence object")?.ok_or_else(|| format!("evidence object {} not found", path.display()))?;

        let git_dir = self.clean_git_dir(format)?;

        let mut child = scrubbed_git_cmd(&self.real_git, Some(git_dir))
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["hash-object", "--stdin", "--no-filters", "--literally", "-t", kind.as_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn git hash-object: {e}"))?;

        let mut stdin = child.stdin.take().ok_or_else(|| "git hash-object stdin unavailable".to_owned())?;
        let stdout_pipe = child.stdout.take().ok_or_else(|| "git hash-object stdout unavailable".to_owned())?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| "git hash-object stderr unavailable".to_owned())?;

        // Drain stdout and stderr concurrently with stdin transmission so a noisy child can never
        // deadlock on pipe buffers, and reap the child on every exit path.
        let mut hasher = raw_b3_hasher();
        let mut len: u64 = 0;
        let mut broken_pipe = false;
        let mut stream_err: Option<String> = None;

        let (stdout_bytes, stderr_bytes) = thread::scope(|s| {
            let out_h = s.spawn(move || drain_bounded(stdout_pipe, MAX_GIT_DIAG_BYTES as usize));
            let err_h = s.spawn(move || drain_bounded(stderr_pipe, MAX_GIT_DIAG_BYTES as usize));

            let mut buf = vec![0u8; STREAM_BUF_BYTES];
            loop {
                let n = match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        stream_err = Some(format!("read evidence object {}: {e}", path.display()));
                        break;
                    }
                };
                len = len.saturating_add(n as u64);
                hasher.update(&buf[..n]);
                if let Err(e) = stdin.write_all(&buf[..n]) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        broken_pipe = true;
                        break;
                    }
                    stream_err = Some(format!("write git hash-object stdin: {e}"));
                    break;
                }
            }
            drop(stdin);
            if stream_err.is_some() {
                let _ = child.kill();
            }
            (out_h.join().unwrap_or_default(), err_h.join().unwrap_or_default())
        });

        let status = child.wait().map_err(|e| format!("wait git hash-object: {e}"))?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        if status.success() && !broken_pipe {
            let oid = GitOid::from_hex(String::from_utf8_lossy(&stdout_bytes).trim(), format)?;
            let raw_blake3 = *hasher.finalize().as_bytes();
            return Ok(HashOutcome::Id { oid, len, raw_blake3 });
        }
        if format == ObjectFormat::Sha1 && is_detector_refusal(&stderr) {
            return Ok(HashOutcome::DetectorRefused { stderr: sanitize_single_line(&stderr) });
        }
        Err(format!("git hash-object failed: {}", sanitize_single_line(&stderr)))
    }

    fn git_info(&self) -> GitHashInfo {
        let Ok(out) = scrubbed_git_cmd(&self.real_git, None).env("LC_ALL", "C").args(["--version", "--build-options"]).output() else {
            return GitHashInfo { version: "unknown".into(), sha1_backend: None, sha256_backend: None };
        };
        parse_git_build_options(&String::from_utf8_lossy(&out.stdout))
    }
}

fn parse_git_build_options(stdout: &str) -> GitHashInfo {
    let mut version = "unknown".to_owned();
    let mut sha1_backend = None;
    let mut sha256_backend = None;
    for (i, line) in stdout.lines().enumerate() {
        let line = line.trim();
        if i == 0 && !line.is_empty() {
            version = sanitize_for_tty(line);
        } else if let Some(rest) = line.strip_prefix("SHA-1:") {
            let val = rest.trim();
            if !val.is_empty() {
                sha1_backend = Some(sanitize_for_tty(val));
            }
        } else if let Some(rest) = line.strip_prefix("SHA-256:") {
            let val = rest.trim();
            if !val.is_empty() {
                sha256_backend = Some(sanitize_for_tty(val));
            }
        }
    }
    GitHashInfo { version, sha1_backend, sha256_backend }
}

/// Where a proved or detector-refused object lives for independent verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectLocation {
    /// Persisted immutably inside `<notebook>/evidence/`.
    SavedFile(PathBuf),
    /// Could not be saved to `<notebook>/evidence/` (e.g. read-only mount or full disk), but
    /// still resides in a Git repository object store as `oid`.
    UnsavedInRepo { git_dir: PathBuf, oid: GitOid, reason: String },
    /// Could not be saved to `<notebook>/evidence/` and came from an ephemeral buffer/fetch.
    UnsavedEphemeral { oid: GitOid, reason: String },
}

/// One of the two objects inspected for a proof or detector-refusal report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvedSide {
    pub kind: ObjKind,
    pub location: ObjectLocation,
    pub len: u64,
    pub raw_blake3: B3Digest,
}

/// Verified proof of a Git hash collision: two distinct Git objects hashed by Git to one Git ID
/// in a single [`prove_files`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionProof {
    oid: GitOid,
    first: ProvedSide,
    second: ProvedSide,
    git_info: GitHashInfo,
}

impl CollisionProof {
    pub fn oid(&self) -> GitOid {
        self.oid
    }

    pub fn first(&self) -> &ProvedSide {
        &self.first
    }

    pub fn second(&self) -> &ProvedSide {
        &self.second
    }

    pub fn git_info(&self) -> &GitHashInfo {
        &self.git_info
    }

    pub fn format_details(&self) -> String {
        let format = self.oid.format();
        let mut lines = vec![
            format!("git id: {} ({})", self.oid.to_hex(), format.as_str()),
            format_side_line("object 1", &self.first),
            format_side_line("object 2", &self.second),
            format!("git: {}", self.git_info.format_line(format)),
            format_verify_header(format),
            standalone_hash_cmd(format, &self.first),
            standalone_hash_cmd(format, &self.second),
        ];
        if self.first.kind == self.second.kind {
            if let (ObjectLocation::SavedFile(p1), ObjectLocation::SavedFile(p2)) = (&self.first.location, &self.second.location) {
                lines.push(format!("  cmp -- {} {}", shell_quote(p1), shell_quote(p2)));
                lines.push("If the first two commands print one ID and cmp reports a difference, you hold proof.".to_owned());
            } else {
                lines.push(
                    "Note: at least one object could not be saved to the evidence dir (see above); do NOT prune `.git/objects` until you copy it elsewhere. If the commands above print one ID and the raw bytes differ, you hold proof.".to_owned(),
                );
            }
        } else {
            lines.push(format!(
                "Their object kinds differ ({} vs {}), so their framed inputs differ; if these two commands print one ID, you hold proof.",
                self.first.kind.as_str(),
                self.second.kind.as_str()
            ));
        }
        lines.join("\n")
    }

    pub fn into_error(self) -> BoltError {
        BoltError::of(FailureKind::CollisionProof(ProofWitness(())), self.format_details())
    }
}

impl From<CollisionProof> for BoltError {
    fn from(proof: CollisionProof) -> Self {
        proof.into_error()
    }
}

/// Report produced when Git's built-in SHA-1 collision detector refuses to hash an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorRefusal {
    format: ObjectFormat,
    first: ProvedSide,
    second: ProvedSide,
    stderr: String,
    git_info: GitHashInfo,
}

impl DetectorRefusal {
    pub fn format(&self) -> ObjectFormat {
        self.format
    }

    pub fn first(&self) -> &ProvedSide {
        &self.first
    }

    pub fn second(&self) -> &ProvedSide {
        &self.second
    }

    pub fn stderr(&self) -> &str {
        &self.stderr
    }

    pub fn git_info(&self) -> &GitHashInfo {
        &self.git_info
    }

    pub fn format_details(&self) -> String {
        let mut lines = vec![
            format_side_line("object 1", &self.first),
            format_side_line("object 2", &self.second),
            format!("git: {}", self.git_info.format_line(self.format)),
            format!("git stderr: {}", self.stderr),
            format_verify_header(self.format),
            standalone_hash_cmd(self.format, &self.first),
            standalone_hash_cmd(self.format, &self.second),
        ];
        if self.first.kind == self.second.kind
            && let (ObjectLocation::SavedFile(p1), ObjectLocation::SavedFile(p2)) = (&self.first.location, &self.second.location)
        {
            lines.push(format!("  cmp -- {} {}", shell_quote(p1), shell_quote(p2)));
        }
        lines.join("\n")
    }

    pub fn into_error(self) -> BoltError {
        BoltError::of(FailureKind::DetectorRefused(DetectorWitness(())), self.format_details())
    }
}

impl From<DetectorRefusal> for BoltError {
    fn from(refusal: DetectorRefusal) -> Self {
        refusal.into_error()
    }
}

fn format_side_line(label: &str, side: &ProvedSide) -> String {
    let where_str = match &side.location {
        ObjectLocation::SavedFile(p) => sanitize_for_tty(&p.to_string_lossy()),
        ObjectLocation::UnsavedInRepo { git_dir, oid, reason } => {
            format!(
                "[NOT saved to evidence dir: {}; still in git dir {} as {}]",
                sanitize_single_line(reason),
                sanitize_for_tty(&git_dir.to_string_lossy()),
                oid.to_hex()
            )
        }
        ObjectLocation::UnsavedEphemeral { oid, reason } => {
            format!("[NOT saved to evidence dir: {}; ephemeral object {}]", sanitize_single_line(reason), oid.to_hex())
        }
    };
    format!("{label}: {} {} bytes blake3:{} {where_str}", side.kind.as_str(), side.len, to_hex(&side.raw_blake3))
}

fn shell_quote(path: &Path) -> String {
    let s = sanitize_for_tty(&path.to_string_lossy());
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn format_verify_header(format: ObjectFormat) -> String {
    let alt = match format {
        ObjectFormat::Sha1 => "shasum -a 1",
        ObjectFormat::Sha256 => "shasum -a 256",
    };
    format!("verify independently (POSIX sh; on macOS use `{alt}` if `sha1sum`/`sha256sum` is absent):")
}

fn standalone_hash_cmd(format: ObjectFormat, side: &ProvedSide) -> String {
    let tool = match format {
        ObjectFormat::Sha1 => "sha1sum",
        ObjectFormat::Sha256 => "sha256sum",
    };
    match &side.location {
        ObjectLocation::SavedFile(p) => format!("  (printf '{} {}\\0'; cat -- {}) | {tool}", side.kind.as_str(), side.len, shell_quote(p)),
        ObjectLocation::UnsavedInRepo { git_dir, oid, .. } => {
            format!(
                "  (printf '{} {}\\0'; git --git-dir {} cat-file {} {}) | {tool}",
                side.kind.as_str(),
                side.len,
                shell_quote(git_dir),
                side.kind.as_str(),
                oid.to_hex()
            )
        }
        ObjectLocation::UnsavedEphemeral { oid, .. } => {
            format!(
                "  # object {} ({} {} bytes) was not persisted; re-fetch to a writable evidence dir to verify independently",
                oid.to_hex(),
                side.kind.as_str(),
                side.len
            )
        }
    }
}

/// Result of attempting to prove a Git hash collision between two saved objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveOutcome {
    /// Both distinct objects were hashed by Git in this call and yielded the same Git ID.
    Proved(CollisionProof),
    /// Git's built-in SHA-1 collision detector refused at least one of the objects.
    DetectorRefused(DetectorRefusal),
    /// Same object kind and identical bytes: refused as not two different objects.
    Identical,
    /// Git hashed both objects and computed two different Git IDs: not a collision.
    DifferentIds { first: GitOid, second: GitOid },
}

fn read_full_chunk(r: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn inspect_pair(
    first: (ObjKind, &Path, ObjectLocation),
    second: (ObjKind, &Path, ObjectLocation),
    max_bytes: u64,
) -> Result<(ProvedSide, ProvedSide, bool), String> {
    let mut fa =
        open_bounded_regular_file_opt(first.1, max_bytes, "evidence object")?.ok_or_else(|| format!("evidence object {} not found", first.1.display()))?;
    let mut fb =
        open_bounded_regular_file_opt(second.1, max_bytes, "evidence object")?.ok_or_else(|| format!("evidence object {} not found", second.1.display()))?;

    let (mut ha, mut hb) = (raw_b3_hasher(), raw_b3_hasher());
    let (mut ba, mut bb) = (vec![0u8; STREAM_BUF_BYTES], vec![0u8; STREAM_BUF_BYTES]);
    let (mut la, mut lb) = (0u64, 0u64);
    let mut same_bytes = true;

    loop {
        let na = read_full_chunk(&mut fa, &mut ba).map_err(|e| format!("read evidence object {}: {e}", first.1.display()))?;
        let nb = read_full_chunk(&mut fb, &mut bb).map_err(|e| format!("read evidence object {}: {e}", second.1.display()))?;
        if na == 0 && nb == 0 {
            break;
        }
        la = la.saturating_add(na as u64);
        lb = lb.saturating_add(nb as u64);
        if la > max_bytes {
            return Err(format!("evidence object {} exceeds {max_bytes}-byte safety limit", first.1.display()));
        }
        if lb > max_bytes {
            return Err(format!("evidence object {} exceeds {max_bytes}-byte safety limit", second.1.display()));
        }
        if na > 0 {
            ha.update(&ba[..na]);
        }
        if nb > 0 {
            hb.update(&bb[..nb]);
        }
        if na != nb || ba[..na] != bb[..nb] {
            same_bytes = false;
        }
    }

    let side_a = ProvedSide { kind: first.0, location: first.2, len: la, raw_blake3: *ha.finalize().as_bytes() };
    let side_b = ProvedSide { kind: second.0, location: second.2, len: lb, raw_blake3: *hb.finalize().as_bytes() };
    Ok((side_a, side_b, same_bytes))
}

/// Internal core of [`prove_files`]: verifies distinctness, asks `hasher` for both Git IDs fresh
/// in this call, confirms the hashed stream matched the pre-inspected bytes, and re-verifies both
/// on-disk files STILL hold those exact bytes after hashing before constructing [`CollisionProof`].
fn prove_files_with(
    hasher: &dyn ObjectHasher,
    format: ObjectFormat,
    first: (ObjKind, &Path, ObjectLocation),
    second: (ObjKind, &Path, ObjectLocation),
) -> Result<ProveOutcome, String> {
    let path_a = first.1;
    let path_b = second.1;
    let (side_a, side_b, same_bytes) = inspect_pair((first.0, path_a, first.2.clone()), (second.0, path_b, second.2.clone()), u64::MAX)?;
    if side_a.kind == side_b.kind && same_bytes {
        return Ok(ProveOutcome::Identical);
    }

    let res_a = hasher.hash_file(format, side_a.kind, path_a)?;
    if let HashOutcome::DetectorRefused { stderr } = res_a {
        return Ok(ProveOutcome::DetectorRefused(DetectorRefusal { format, first: side_a, second: side_b, stderr, git_info: hasher.git_info() }));
    }
    let res_b = hasher.hash_file(format, side_b.kind, path_b)?;
    if let HashOutcome::DetectorRefused { stderr } = res_b {
        return Ok(ProveOutcome::DetectorRefused(DetectorRefusal { format, first: side_a, second: side_b, stderr, git_info: hasher.git_info() }));
    }

    let (HashOutcome::Id { oid: oid_a, len: len_a, raw_blake3: b3_a }, HashOutcome::Id { oid: oid_b, len: len_b, raw_blake3: b3_b }) = (res_a, res_b) else {
        unreachable!("detector refusal returned above");
    };

    if len_a != side_a.len || b3_a != side_a.raw_blake3 {
        return Err(format!("evidence object {} changed while hashing", path_a.display()));
    }
    if len_b != side_b.len || b3_b != side_b.raw_blake3 {
        return Err(format!("evidence object {} changed while hashing", path_b.display()));
    }
    if oid_a.format() != format || oid_b.format() != format {
        return Err(format!("hasher returned unexpected object format (expected {})", format.as_str()));
    }
    if oid_a != oid_b {
        return Ok(ProveOutcome::DifferentIds { first: oid_a, second: oid_b });
    }

    // Re-verify both on-disk files STILL hold the exact proved bytes (e.g. if side 1 changed
    // while side 2 was being hashed) before issuing a CollisionProof.
    let (post_a, post_b, post_same) = inspect_pair((first.0, path_a, first.2), (second.0, path_b, second.2), u64::MAX)?;
    if post_a.len != side_a.len || post_a.raw_blake3 != side_a.raw_blake3 {
        return Err(format!("evidence object {} changed while hashing", path_a.display()));
    }
    if post_b.len != side_b.len || post_b.raw_blake3 != side_b.raw_blake3 {
        return Err(format!("evidence object {} changed while hashing", path_b.display()));
    }
    if post_a.kind == post_b.kind && post_same {
        return Ok(ProveOutcome::Identical);
    }

    Ok(ProveOutcome::Proved(CollisionProof { oid: oid_a, first: post_a, second: post_b, git_info: hasher.git_info() }))
}

/// The sole public constructor of [`CollisionProof`]: requires a production [`GitHasher`] backed
/// by stock `git hash-object`.
pub fn prove_files(hasher: &GitHasher, format: ObjectFormat, first: (ObjKind, &Path), second: (ObjKind, &Path)) -> Result<ProveOutcome, String> {
    prove_files_with(
        hasher,
        format,
        (first.0, first.1, ObjectLocation::SavedFile(first.1.to_path_buf())),
        (second.0, second.1, ObjectLocation::SavedFile(second.1.to_path_buf())),
    )
}

/// Convenience wrapper over [`prove_files`] for two [`SavedObject`] records.
/// Never trusts the filenames' recorded Git IDs: always hashes both files fresh with Git.
pub fn prove_saved(hasher: &GitHasher, first: &SavedObject, second: &SavedObject) -> Result<ProveOutcome, String> {
    let format = first.oid.format();
    if second.oid.format() != format {
        return Err(format!("cannot compare evidence objects of different formats ({} vs {})", format.as_str(), second.oid.format().as_str()));
    }
    prove_files(hasher, format, (first.kind, &first.path), (second.kind, &second.path))
}

/// Stream a raw object directly from `repo` into a staged temp file inside `evidence_dir`,
/// publishing it ONLY AFTER `cat-file --batch-command` verifies exact declared byte length and
/// trailing LF framing.
pub fn save_repo_object(repo: &mut GitRepo, evidence_dir: &Path, oid: GitOid) -> Result<SaveOutcome<SavedObject>, SaveError> {
    let staged = repo.stream_any_object_oid(
        &oid,
        |e| SaveError::Io(e.message),
        |kind, size, reader| stage_object_from_reader(evidence_dir, oid, kind, reader, u64::MAX, Some(size)),
    )?;
    staged.publish()
}

/// Typed handle for best-effort evidence capture, eliminating `notebook_path` vs
/// `evidence_dir` path-confusion bugs and carrying `--read-only` automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSink {
    evidence_dir: PathBuf,
    read_only: bool,
}

impl EvidenceSink {
    pub fn from_notebook(notebook_path: &Path, read_only: bool) -> Self {
        Self { evidence_dir: evidence_dir_for_notebook(notebook_path), read_only }
    }

    pub fn from_dir(evidence_dir: PathBuf, read_only: bool) -> Self {
        Self { evidence_dir, read_only }
    }

    /// Default CLI evidence sink (`None` when `GIT_BOLT_NO_NOTEBOOK=1` or default path unavailable).
    pub fn default_for_cli(read_only: bool) -> Option<Self> {
        if crate::hooks::env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
            return None;
        }
        Notebook::default_path().ok().map(|p| Self::from_notebook(&p, read_only))
    }

    pub fn evidence_dir(&self) -> &Path {
        &self.evidence_dir
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn capture_disagreeing_objects(&self, repo: &mut GitRepo, err: BoltError, oids: &[GitOid]) -> BoltError {
        capture_disagreeing_objects_in_dir(repo, &self.evidence_dir, err, oids, self.read_only)
    }

    /// If `err` is a stated-digest disagreement, capture `oid` (plus its root tree when a commit).
    pub fn capture_stated_oid(&self, repo: &mut GitRepo, oid: GitOid, err: BoltError) -> BoltError {
        if err.kind() != FailureKind::StatedDigest {
            return err;
        }
        let oids = commit_and_root_tree_oids(repo, oid);
        self.capture_disagreeing_objects(repo, err, &oids)
    }

    /// If `err` is a stated-digest disagreement, resolve `rev` and capture its commit + root tree.
    pub fn capture_stated_rev(&self, repo: &mut GitRepo, rev: &str, err: BoltError) -> BoltError {
        if err.kind() != FailureKind::StatedDigest {
            return err;
        }
        let raw_oid = match repo.rev_parse_oid(rev) {
            Ok(oid) => oid,
            Err(reason) => {
                return err.with_note(format!(
                    "evidence NOT saved for {}: {reason}\nDo NOT prune `.git/objects` until you have copied the disagreeing object(s) elsewhere.",
                    sanitize_for_tty(rev)
                ));
            }
        };
        let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
        let mut oids = commit_and_root_tree_oids(repo, target);
        if raw_oid != target {
            oids.insert(0, raw_oid);
        }
        self.capture_disagreeing_objects(repo, err, &oids)
    }

    /// If `err` is a stated-digest disagreement, resolve `tag` and capture its tag object (when
    /// annotated), target commit, and root tree.
    pub fn capture_stated_tag(&self, repo: &mut GitRepo, tag: &str, err: BoltError) -> BoltError {
        if err.kind() != FailureKind::StatedDigest {
            return err;
        }
        let full = if tag.starts_with("refs/tags/") { tag.to_owned() } else { format!("refs/tags/{tag}") };
        let raw_oid = match repo.rev_parse_oid(&full) {
            Ok(oid) => oid,
            Err(reason) => {
                return err.with_note(format!(
                    "evidence NOT saved for {}: {reason}\nDo NOT prune `.git/objects` until you have copied the disagreeing object(s) elsewhere.",
                    sanitize_for_tty(tag)
                ));
            }
        };
        let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
        let mut oids = commit_and_root_tree_oids(repo, target);
        if raw_oid != target {
            oids.insert(0, raw_oid);
        }
        self.capture_disagreeing_objects(repo, err, &oids)
    }

    pub fn capture_raw_object_bytes(&self, real_git: &Path, oid: GitOid, kind: ObjKind, raw: &[u8]) -> Result<String, BoltError> {
        capture_raw_object_bytes(&self.evidence_dir, real_git, oid, kind, raw, self.read_only)
    }
}

struct Candidate<'a> {
    kind: ObjKind,
    path: &'a Path,
    location: ObjectLocation,
}

impl SavedObject {
    fn as_saved_candidate(&self) -> Candidate<'_> {
        Candidate { kind: self.kind, path: &self.path, location: ObjectLocation::SavedFile(self.path.clone()) }
    }
}

/// Compare `current` against every distinct entry in `existing`, collecting ALL findings
/// (including comparison errors when `strict_errors` is true) so an already-established
/// exit-4 proof or exit-2 detector refusal is NEVER discarded by a later error.
fn compare_against_saved_inner(
    hasher: &dyn ObjectHasher,
    existing: &[SavedObject],
    current: Candidate<'_>,
    oid: GitOid,
    strict_errors: bool,
) -> Option<BoltError> {
    let format = oid.format();
    let mut findings: Vec<BoltError> = Vec::new();
    for prev in existing {
        // Never skip solely on filename digest: skip only when pointing at the exact same file path
        // so a damaged on-disk evidence file whose filename happens to match is still checked!
        if prev.path == current.path {
            continue;
        }
        match prove_files_with(
            hasher,
            format,
            (prev.kind, &prev.path, ObjectLocation::SavedFile(prev.path.clone())),
            (current.kind, current.path, current.location.clone()),
        ) {
            Ok(ProveOutcome::Proved(proof)) => findings.push(BoltError::from(proof)),
            Ok(ProveOutcome::DetectorRefused(refusal)) => findings.push(BoltError::from(refusal)),
            Ok(ProveOutcome::Identical | ProveOutcome::DifferentIds { .. }) => {}
            Err(e) => {
                if strict_errors {
                    findings.push(BoltError::own_files(format!("compare saved evidence for {}: {e}", oid.to_hex())));
                } else {
                    eprintln!("git-bolt: warning: could not compare saved evidence for {}: {e}", oid.to_hex());
                }
            }
        }
    }
    if findings.is_empty() { None } else { Some(BoltError::join(findings)) }
}

fn compare_against_saved_strict(hasher: &dyn ObjectHasher, existing: &[SavedObject], current: Candidate<'_>, oid: GitOid) -> Option<BoltError> {
    compare_against_saved_inner(hasher, existing, current, oid, true)
}

fn compare_against_saved_best_effort(hasher: &dyn ObjectHasher, existing: &[SavedObject], current: Candidate<'_>, oid: GitOid) -> Option<BoltError> {
    compare_against_saved_inner(hasher, existing, current, oid, false)
}

/// Fallback when saving to `evidence_dir` failed (e.g. a read-only mount on `--read-only` runs
/// or a full disk) while `evidence_dir` already holds another object for `oid`: stage into a
/// private scratch file and run `prove_files_with` with a truthful `location` so the report
/// never references a deleted temp path.
fn compare_via_scratch(
    hasher: &dyn ObjectHasher,
    existing: &[SavedObject],
    oid: GitOid,
    location: ObjectLocation,
    stage: impl FnOnce(&Path) -> Result<SaveOutcome<SavedObject>, SaveError>,
) -> Option<BoltError> {
    if existing.is_empty() {
        return None;
    }
    let tmp = match TempDirGuard::create("evidence-scratch") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("git-bolt: warning: could not create scratch dir to compare {}: {e}", oid.to_hex());
            return None;
        }
    };
    let saved = match stage(tmp.path()) {
        Ok(o) => o.into_inner(),
        Err(e) => {
            eprintln!("git-bolt: warning: could not stage {} in scratch to compare against saved evidence: {e}", oid.to_hex());
            return None;
        }
    };
    let cand = Candidate { kind: saved.kind, path: &saved.path, location };
    compare_against_saved_best_effort(hasher, existing, cand, oid)
}

fn prove_repo_object_via_scratch(repo: &mut GitRepo, existing: &[SavedObject], oid: GitOid, save_reason: &str) -> Option<BoltError> {
    let hasher = GitHasher::for_repo(repo);
    let loc = ObjectLocation::UnsavedInRepo { git_dir: repo.git_dir.clone(), oid, reason: save_reason.to_owned() };
    compare_via_scratch(&hasher, existing, oid, loc, |dir| save_repo_object(repo, dir, oid))
}

fn prove_raw_bytes_via_scratch(real_git: &Path, existing: &[SavedObject], oid: GitOid, kind: ObjKind, raw: &[u8], save_reason: &str) -> Option<BoltError> {
    let hasher = GitHasher::new(real_git.to_path_buf());
    let loc = ObjectLocation::UnsavedEphemeral { oid, reason: save_reason.to_owned() };
    compare_via_scratch(&hasher, existing, oid, loc, |dir| save_object_bytes(dir, oid, kind, raw))
}

/// Return `[oid, root_tree_oid]` when `oid` is a commit readable from `repo`, else `[oid]`.
/// Used by stated-digest findings (`Bolt-Tree`, `Bolt-Commit`, `+blake3-`, commit headers) so
/// both the target commit and its root tree are saved as evidence.
pub fn commit_and_root_tree_oids(repo: &mut GitRepo, oid: GitOid) -> Vec<GitOid> {
    let mut out = vec![oid];
    if let Ok((ObjKind::Commit, raw)) = repo.read_object_oid(&oid)
        && let Ok(parsed) = crate::chain::parse_commit_oid(raw, repo.object_format)
        && parsed.tree != oid
    {
        out.push(parsed.tree);
    }
    out
}

/// Check every watched Git ID in `<notebook>/evidence/` against `repo`.
///
/// Costs one `stat` when no evidence directory exists (every normal machine). When a watched ID
/// is present in `repo`, saves its raw bytes into `evidence/` (unless `read_only`, in which case
/// nothing is written to `evidence/` and existing saved objects are compared via scratch so exit 4
/// still fires), reloads the index so concurrent captures see each other, and runs [`prove_files`]
/// against every distinct saved copy for that ID.
pub fn check_watched_in_repo(repo: &mut GitRepo, notebook_path: &Path, read_only: bool) -> Result<(), BoltError> {
    let ev_dir = evidence_dir_for_notebook(notebook_path);
    let index = EvidenceIndex::load(&ev_dir).map_err(BoltError::own_files)?;
    if index.is_empty() {
        return Ok(());
    }
    let hasher = GitHasher::for_repo(repo);
    let mut findings: Vec<BoltError> = Vec::new();
    for &oid in index.watched_oids() {
        if oid.format() != repo.object_format {
            continue;
        }
        match repo.object_info_oid(&oid) {
            Ok(_) => {}
            Err(e) if e.kind == StoreErrorKind::Missing => continue,
            Err(e) => {
                eprintln!("git-bolt: warning: could not inspect watched object {}: {}", oid.to_hex(), e.message);
                continue;
            }
        }
        if read_only {
            eprintln!("git-bolt: warning: could not save watched object {} to {} (read-only mode)", oid.to_hex(), ev_dir.display());
            if let Some(f) = prove_repo_object_via_scratch(repo, index.objects_for(&oid), oid, "read-only mode") {
                findings.push(f);
            }
            continue;
        }
        let had_before = !index.objects_for(&oid).is_empty();
        match save_repo_object(repo, &ev_dir, oid) {
            Ok(outcome) => {
                let saved = outcome.as_ref();
                if outcome.is_new() && !had_before {
                    eprintln!("git-bolt: saved watched object {} {} to {}", saved.kind.as_str(), oid.to_hex(), saved.path.display());
                }
                // Reload after publication so concurrent first captures always see each other.
                let fresh = EvidenceIndex::load(&ev_dir).unwrap_or_else(|_| index.clone());
                if let Some(f) = compare_against_saved_best_effort(&hasher, fresh.objects_for(&oid), saved.as_saved_candidate(), oid) {
                    findings.push(f);
                }
            }
            Err(save_err) => {
                let msg = save_err.to_string();
                eprintln!("git-bolt: warning: could not save watched object {} to {}: {msg}", oid.to_hex(), ev_dir.display());
                if msg.contains("does not match expected digest; refusing to overwrite") {
                    findings.push(BoltError::own_files(msg.clone()));
                }
                if let Some(f) = prove_repo_object_via_scratch(repo, index.objects_for(&oid), oid, &msg) {
                    findings.push(f);
                }
            }
        }
    }
    if !findings.is_empty() {
        return Err(BoltError::join(findings));
    }
    Ok(())
}

/// Save every disagreeing object from `repo` into `<notebook>/evidence/` at the moment of a
/// finding (unless `read_only`, which writes nothing to `evidence/` while still comparing via
/// scratch so exit 4 can fire), reload the evidence index to catch concurrent captures, compare
/// ALL saved and scratch-staged objects against existing evidence without abandoning remaining
/// candidates, and return either the highest-ranked proved/detector finding (retaining any unsaved
/// warnings) or the original error with saved paths (and clear note ONLY when every object saved).
pub fn capture_disagreeing_objects(repo: &mut GitRepo, notebook_path: &Path, err: BoltError, oids: &[GitOid], read_only: bool) -> BoltError {
    EvidenceSink::from_notebook(notebook_path, read_only).capture_disagreeing_objects(repo, err, oids)
}

fn capture_disagreeing_objects_in_dir(repo: &mut GitRepo, ev_dir: &Path, err: BoltError, oids: &[GitOid], read_only: bool) -> BoltError {
    if oids.is_empty() || err.is_proof() {
        return err;
    }
    let unique: BTreeSet<GitOid> = oids.iter().copied().collect();
    let (initial_index, index_load_err) = match EvidenceIndex::load(ev_dir) {
        Ok(idx) => (idx, None),
        Err(load_err) => (EvidenceIndex::default(), Some(load_err)),
    };

    let mut saved_now: Vec<SavedObject> = Vec::new();
    let mut unsaved_now: Vec<(GitOid, String)> = Vec::new();
    let mut lines = Vec::new();
    if let Some(load_err) = &index_load_err {
        lines.push(format!("warning: could not read existing evidence index ({load_err}); saving disagreeing object(s) anyway"));
    }

    // Phase 1: capture EVERY disagreeing candidate before running comparisons so an early proof
    // never abandons saving the remaining disagreeing objects. In `--read-only` mode, write
    // nothing to `evidence/` even when the directory is writable.
    for oid in unique {
        if read_only {
            let reason = "read-only mode".to_owned();
            lines.push(format!("evidence NOT saved for {}: {reason}", oid.to_hex()));
            unsaved_now.push((oid, reason));
            continue;
        }
        match save_repo_object(repo, ev_dir, oid) {
            Ok(outcome) => {
                let saved = outcome.into_inner();
                lines.push(format!("saved evidence: {} {} -> {}", saved.kind.as_str(), oid.to_hex(), saved.path.display()));
                saved_now.push(saved);
            }
            Err(save_err) => {
                let reason = save_err.to_string();
                lines.push(format!("evidence NOT saved for {}: {reason}", oid.to_hex()));
                let _ = save_watch_note(ev_dir, oid, &format!("disagreement (object not saved: {reason})\n"));
                unsaved_now.push((oid, reason));
            }
        }
    }

    // Phase 2: reload index after publication (catching concurrent captures) and compare ALL sides.
    let fresh_index = EvidenceIndex::load(ev_dir).unwrap_or(initial_index);
    let hasher = GitHasher::for_repo(repo);
    let mut upgraded: Vec<BoltError> = Vec::new();
    for saved in &saved_now {
        if let Some(f) = compare_against_saved_best_effort(&hasher, fresh_index.objects_for(&saved.oid), saved.as_saved_candidate(), saved.oid) {
            upgraded.push(f);
        }
    }
    for (oid, reason) in &unsaved_now {
        if let Some(f) = prove_repo_object_via_scratch(repo, fresh_index.objects_for(oid), *oid, reason) {
            upgraded.push(f);
        }
    }

    let any_unsaved = !unsaved_now.is_empty();
    let any_saved = !saved_now.is_empty();
    if !upgraded.is_empty() {
        upgraded.push(err);
        let mut best = BoltError::join(upgraded);
        if !lines.is_empty() {
            best = best.with_note(lines.join("\n"));
        }
        if any_unsaved {
            best = best.with_note("Do NOT prune `.git/objects` until you have copied the unsaved object(s) elsewhere.");
        }
        return best;
    }

    if !any_unsaved && any_saved {
        lines.push("The disagreeing bytes are saved above; see SECURITY.md before clearing unreachable objects from this clone.".to_owned());
    } else {
        lines.push("Do NOT prune `.git/objects` until you have copied the unsaved object(s) elsewhere.".to_owned());
    }
    err.with_note(lines.join("\n"))
}

/// Capture raw bytes already held in memory (used by CLI workflow pin verification before the
/// ephemeral fetch repository is deleted), upgrading to `Err(BoltError)` if a collision is proved
/// against existing evidence (including via scratch when `read_only` or write fails).
pub fn capture_raw_object_bytes(evidence_dir: &Path, real_git: &Path, oid: GitOid, kind: ObjKind, raw: &[u8], read_only: bool) -> Result<String, BoltError> {
    let (initial_index, load_warn) = match EvidenceIndex::load(evidence_dir) {
        Ok(idx) => (idx, None),
        Err(e) => (EvidenceIndex::default(), Some(e)),
    };
    if read_only {
        if let Some(f) = prove_raw_bytes_via_scratch(real_git, initial_index.objects_for(&oid), oid, kind, raw, "read-only mode") {
            return Err(f);
        }
        return Ok(format!("evidence NOT saved for {} (read-only mode)", oid.to_hex()));
    }
    let hasher = GitHasher::new(real_git.to_path_buf());
    match save_object_bytes(evidence_dir, oid, kind, raw) {
        Ok(outcome) => {
            let saved = outcome.into_inner();
            let fresh = EvidenceIndex::load(evidence_dir).unwrap_or(initial_index);
            if let Some(f) = compare_against_saved_best_effort(&hasher, fresh.objects_for(&oid), saved.as_saved_candidate(), oid) {
                return Err(f);
            }
            let base = format!("saved evidence: {} {} -> {}", kind.as_str(), oid.to_hex(), saved.path.display());
            Ok(match load_warn {
                Some(w) => format!("{base} (warning: existing evidence index unreadable: {w})"),
                None => base,
            })
        }
        Err(e) => {
            if let Some(f) = prove_raw_bytes_via_scratch(real_git, initial_index.objects_for(&oid), oid, kind, raw, &e.to_string()) {
                return Err(f);
            }
            let note_body = format!("git id: {} ({})\nreason: could not save raw bytes ({e})\n", oid.to_hex(), oid.format().as_str());
            let _ = save_watch_note(evidence_dir, oid, &note_body);
            Ok(format!("evidence NOT saved for {}: {e}", oid.to_hex()))
        }
    }
}

/// Summary returned by [`find_in_repos`] (`git bolt evidence find <repo>...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceFindReport {
    pub evidence_dir: PathBuf,
    pub watched_checked: usize,
    pub repos_searched: usize,
    pub newly_saved: usize,
}

/// Compare every pre-existing distinct pair already stored in `index` (e.g. files copied from
/// another machine or retained across a Git SHA-1 backend change) even when no searched repo
/// holds that Git ID.
fn compare_preexisting_pairs(hasher: &dyn ObjectHasher, index: &EvidenceIndex) -> Option<BoltError> {
    let mut findings: Vec<BoltError> = Vec::new();
    for &oid in index.watched_oids() {
        let objs = index.objects_for(&oid);
        for i in 0..objs.len() {
            if let Some(f) = compare_against_saved_strict(hasher, &objs[i + 1..], objs[i].as_saved_candidate(), oid) {
                findings.push(f);
            }
        }
    }
    if findings.is_empty() { None } else { Some(BoltError::join(findings)) }
}

/// Search `repo_paths` for every watched Git ID in `<notebook>/evidence/`, and also compare any
/// pre-existing distinct pairs already saved in `evidence/`.
/// Any matching object found is saved immutably into `evidence/` and proved against every other
/// distinct copy already saved (including one just found in an earlier repository argument).
/// Comparison errors fail closed while never discarding an established exit-4 proof.
pub fn find_in_repos(notebook_path: &Path, repo_paths: &[PathBuf]) -> Result<EvidenceFindReport, BoltError> {
    let ev_dir = evidence_dir_for_notebook(notebook_path);
    let index = EvidenceIndex::load(&ev_dir).map_err(BoltError::own_files)?;
    let watched_checked = index.watched_oids().len();
    if index.is_empty() {
        return Ok(EvidenceFindReport { evidence_dir: ev_dir, watched_checked: 0, repos_searched: 0, newly_saved: 0 });
    }

    let mut newly_saved = 0usize;
    let mut repos_searched = 0usize;
    let mut findings: Vec<BoltError> = Vec::new();
    if index.watched_oids().any(|oid| index.objects_for(oid).len() >= 2) {
        match GitHasher::from_system() {
            Ok(sys_hasher) => {
                if let Some(f) = compare_preexisting_pairs(&sys_hasher, &index) {
                    findings.push(f);
                }
            }
            Err(e) => findings.push(BoltError::policy(e)),
        }
    }
    for repo_path in repo_paths {
        let mut repo = match GitRepo::open(Some(repo_path)) {
            Ok(r) => r,
            Err(e) => {
                findings.push(BoltError::policy(e));
                continue;
            }
        };
        repos_searched += 1;
        let hasher = GitHasher::for_repo(&repo);
        for &oid in index.watched_oids() {
            if oid.format() != repo.object_format {
                continue;
            }
            match repo.object_info_oid(&oid) {
                Ok(_) => {}
                Err(e) if e.kind == StoreErrorKind::Missing => continue,
                Err(e) => {
                    findings.push(BoltError::policy(format!("inspect {} in {}: {}", oid.to_hex(), repo_path.display(), e.message)));
                    continue;
                }
            }
            let outcome = match save_repo_object(&mut repo, &ev_dir, oid) {
                Ok(o) => o,
                Err(e) => {
                    let reason = e.to_string();
                    findings.push(BoltError::own_files(format!("save evidence for {}: {reason}", oid.to_hex())));
                    let current_index = EvidenceIndex::load(&ev_dir).unwrap_or_else(|_| index.clone());
                    if let Some(f) = prove_repo_object_via_scratch(&mut repo, current_index.objects_for(&oid), oid, &reason) {
                        findings.push(f);
                    }
                    continue;
                }
            };
            if outcome.is_new() {
                newly_saved += 1;
            }
            let saved = outcome.into_inner();
            let fresh = match EvidenceIndex::load(&ev_dir) {
                Ok(idx) => idx,
                Err(e) => {
                    findings.push(BoltError::own_files(e));
                    continue;
                }
            };
            if let Some(f) = compare_against_saved_strict(&hasher, fresh.objects_for(&oid), saved.as_saved_candidate(), oid) {
                findings.push(f);
            }
        }
    }
    if !findings.is_empty() {
        return Err(BoltError::join(findings));
    }

    Ok(EvidenceFindReport { evidence_dir: ev_dir, watched_checked, repos_searched, newly_saved })
}

/// Help line for exit code 4 (kept in this module so no other file outside `error.rs` mentions it).
pub const EXIT_4_USAGE_LINE: &str = "            4 = proof of a hash collision (two distinct objects hashed by Git to one Git ID).\n";

/// Subcommand help text for `git bolt evidence`.
pub const EVIDENCE_HELP: &str = "usage:\n  git bolt evidence [list] [--notebook <path>]\n  git bolt evidence find [--notebook <path>] <repo>...\n\nList raw objects and watched Git IDs saved in `<notebook>/evidence/`, or search named repositories for any watched ID (exiting 4 with `PROOF OF A HASH COLLISION` if Git hashes two distinct objects to the same Git ID).\n";

/// Format the non-collision summary line for `git bolt evidence find`.
pub fn format_find_summary(report: &EvidenceFindReport) -> String {
    if report.watched_checked == 0 {
        format!("git-bolt evidence find: no saved evidence or watched Git IDs in {}", report.evidence_dir.display())
    } else {
        format!(
            "git-bolt evidence find: checked {} watched ID(s) across {} repo(s) ({} newly saved in {}); no hash collision proved.",
            report.watched_checked,
            report.repos_searched,
            report.newly_saved,
            report.evidence_dir.display()
        )
    }
}

/// Human-readable inventory of `<notebook>/evidence/` for `git bolt evidence [list]`.
pub fn format_evidence_list(notebook_path: &Path) -> Result<String, BoltError> {
    let ev_dir = evidence_dir_for_notebook(notebook_path);
    let index = EvidenceIndex::load(&ev_dir).map_err(BoltError::own_files)?;
    if index.is_empty() {
        return Ok(format!("evidence dir: {}\n(empty — no saved objects or watched Git IDs)", ev_dir.display()));
    }
    let mut lines = vec![format!("evidence dir: {}", ev_dir.display())];
    for &oid in index.watched_oids() {
        let objs = index.objects_for(&oid);
        if objs.is_empty() {
            lines.push(format!("  {} ({}) [watched, no raw bytes saved yet]", oid.to_hex(), oid.format().as_str()));
        } else {
            for obj in objs {
                lines.push(format!(
                    "  {} ({}) {} blake3:{} {}",
                    oid.to_hex(),
                    oid.format().as_str(),
                    obj.kind.as_str(),
                    to_hex(&obj.raw_blake3),
                    obj.path.display()
                ));
            }
        }
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn test_info() -> GitHashInfo {
        GitHashInfo { version: "git version 2.56.0".into(), sha1_backend: Some("SHA1_DC".into()), sha256_backend: Some("SHA256_BLK".into()) }
    }

    /// Private unit-test stand-in hasher: no real Git SHA-1 collision is available to the test
    /// suite, so positive `CollisionProof` and `DetectorRefused` paths are exercised through this
    /// private stand-in while real [`GitHasher`] exercises identical-byte refusal and distinct-ID
    /// rejection on real Git in both SHA-1 and SHA-256 formats.
    struct StubHasher {
        calls: Cell<usize>,
        reply: Box<dyn Fn(ObjectFormat, ObjKind, &Path, u64, B3Digest) -> Result<HashOutcome, String>>,
    }

    impl StubHasher {
        fn new(reply: impl Fn(ObjectFormat, ObjKind, &Path, u64, B3Digest) -> Result<HashOutcome, String> + 'static) -> Self {
            Self { calls: Cell::new(0), reply: Box::new(reply) }
        }
    }

    impl ObjectHasher for StubHasher {
        fn hash_file(&self, format: ObjectFormat, kind: ObjKind, path: &Path) -> Result<HashOutcome, String> {
            self.calls.set(self.calls.get() + 1);
            let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let b3 = raw_b3_hash(&bytes);
            (self.reply)(format, kind, path, bytes.len() as u64, b3)
        }

        fn git_info(&self) -> GitHashInfo {
            test_info()
        }
    }

    fn saved_loc(p: &Path) -> ObjectLocation {
        ObjectLocation::SavedFile(p.to_path_buf())
    }

    #[test]
    fn evidence_dir_sits_beside_single_file_or_inside_sharded_notebook() {
        let tmp = TempDirGuard::create("ev-dir").unwrap();
        let sharded = tmp.path().join("notebook");
        assert_eq!(evidence_dir_for_notebook(&sharded), sharded.join("evidence"));

        let tsv = tmp.path().join("book.tsv");
        assert_eq!(evidence_dir_for_notebook(&tsv), tmp.path().join("book.tsv.evidence"));

        let plain_file = tmp.path().join("flat-notebook");
        fs::write(&plain_file, b"# git-bolt-notebook-v1\n").unwrap();
        assert_eq!(evidence_dir_for_notebook(&plain_file), tmp.path().join("flat-notebook.evidence"));
    }

    #[test]
    fn saving_is_idempotent_verifies_existing_content_and_separates_distinct_bytes_and_kinds() {
        let tmp = TempDirGuard::create("ev-save").unwrap();
        let ev = tmp.path().join("evidence");
        let oid = GitOid::Sha1([0xab; 20]);

        // Absent evidence dir loads as empty without creating the directory.
        assert!(EvidenceIndex::load(&ev).unwrap().is_empty());
        assert!(!ev.exists());

        let first = save_object_bytes(&ev, oid, ObjKind::Blob, b"hello").unwrap();
        assert!(first.is_new());
        let saved_a = first.into_inner();
        let expected_b3 = raw_b3_hash(b"hello");
        assert_eq!(saved_a.raw_blake3, expected_b3);
        assert_eq!(saved_a.path.file_name().unwrap().to_str().unwrap(), format!("sha1-{}-blob-{}", oid.to_hex(), to_hex(&expected_b3)));
        assert_eq!(fs::read(&saved_a.path).unwrap(), b"hello");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&ev).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(&saved_a.path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Saving identical bytes again reports AlreadySaved and does not replace the inode.
        #[cfg(unix)]
        let ino_before = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&saved_a.path).unwrap().ino()
        };
        let dup = save_object_bytes(&ev, oid, ObjKind::Blob, b"hello").unwrap();
        assert!(!dup.is_new());
        assert_eq!(dup.into_inner(), saved_a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&saved_a.path).unwrap().ino(), ino_before);
        }

        // If an existing destination file is damaged on disk, saving MUST fail closed rather than
        // claiming AlreadySaved or overwriting it.
        fs::write(&saved_a.path, b"CORRUPTED").unwrap();
        let corrupt = save_object_bytes(&ev, oid, ObjKind::Blob, b"hello").unwrap_err();
        assert!(matches!(corrupt, SaveError::Io(ref m) if m.contains("does not match expected digest")), "{corrupt:?}");
        assert_eq!(fs::read(&saved_a.path).unwrap(), b"CORRUPTED", "must never overwrite existing file");
        // Restore good bytes so remaining assertions check normal multi-object index.
        fs::write(&saved_a.path, b"hello").unwrap();

        // Different bytes under the same Git ID become a second file; same bytes under a second kind become a third.
        let second = save_object_bytes(&ev, oid, ObjKind::Blob, b"world").unwrap();
        assert!(second.is_new());
        let third = save_object_bytes(&ev, oid, ObjKind::Tree, b"hello").unwrap();
        assert!(third.is_new());

        // Watch note is also idempotent and refuses damaged destinations.
        let watched_only = GitOid::Sha256([0xcd; 32]);
        let note = save_watch_note(&ev, watched_only, "set aside conflict\n").unwrap();
        assert!(note.is_new());
        let note_path = note.into_inner();
        assert!(!save_watch_note(&ev, watched_only, "set aside conflict\n").unwrap().is_new());
        fs::write(&note_path, b"tampered").unwrap();
        assert!(save_watch_note(&ev, watched_only, "set aside conflict\n").unwrap_err().contains("does not match expected digest"));
        fs::write(&note_path, b"set aside conflict\n").unwrap();

        // Notebook snapshot saving (#184) preserves exact bytes without overwriting and stays invisible to EvidenceIndex.
        let snap_bytes = b"# git-bolt-notebook-v1\nblob\t1111\taaaa\n";
        let snap1 = save_notebook_snapshot(&ev, "04.tsv", snap_bytes).unwrap();
        assert!(snap1.is_new());
        let snap_path = snap1.into_inner();
        assert_eq!(fs::read(&snap_path).unwrap(), snap_bytes);
        assert!(!save_notebook_snapshot(&ev, "04.tsv", snap_bytes).unwrap().is_new());
        fs::write(&snap_path, b"tampered snapshot\n").unwrap();
        assert!(save_notebook_snapshot(&ev, "04.tsv", snap_bytes).unwrap_err().contains("does not match expected digest"));
        fs::write(&snap_path, snap_bytes).unwrap();

        fs::write(ev.join("ab.tsv.damaged-1"), b"backup shard").unwrap();
        fs::write(ev.join(".stray-temp"), b"ignore").unwrap();

        let idx = EvidenceIndex::load(&ev).unwrap();
        assert!(!idx.is_empty());
        assert!(idx.is_watched(&oid));
        assert!(idx.is_watched(&watched_only));
        assert!(!idx.is_watched(&GitOid::Sha1([0x11; 20])));
        assert_eq!(idx.objects_for(&oid).len(), 3);
        assert_eq!(idx.objects_for(&watched_only).len(), 0);
    }

    #[test]
    fn oversized_and_truncated_streams_leave_nothing_published() {
        let tmp = TempDirGuard::create("ev-limit").unwrap();
        let ev = tmp.path().join("evidence");
        let oid = GitOid::Sha1([0x22; 20]);

        let ok = save_object_from_reader_with_limit(&ev, oid, ObjKind::Blob, Cursor::new(b"12345"), 5).unwrap();
        assert!(ok.is_new());

        let err = save_object_from_reader_with_limit(&ev, oid, ObjKind::Blob, Cursor::new(b"123456"), 5).unwrap_err();
        assert_eq!(err, SaveError::TooLarge { limit: 5 });

        // Truncated stream (declared 10 bytes, EOF at 5): staging fails and nothing is published.
        let trunc = stage_object_from_reader(&ev, oid, ObjKind::Blob, Cursor::new(b"12345"), 100, Some(10));
        assert!(matches!(trunc, Err(SaveError::Io(ref m)) if m.contains("truncated object stream")));

        let entries: Vec<_> = fs::read_dir(&ev).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(entries.len(), 1, "oversized/truncated saves must leave neither partial files nor temps: {entries:?}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_evidence_dir_entries_and_proof_inputs_are_refused() {
        use std::os::unix::fs::symlink;
        let tmp = TempDirGuard::create("ev-sym").unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = tmp.path().join("evidence");
        symlink(&real_dir, &link_dir).unwrap();

        // Each refusal is matched by its own words: the paths in these messages sit under the temp
        // dir, so a bare "symlink" would also match a TMPDIR that happens to contain the word.
        assert!(EvidenceIndex::load(&link_dir).unwrap_err().starts_with("refusing to read symlinked evidence dir "));
        assert!(matches!(save_object_bytes(&link_dir, GitOid::Sha1([1; 20]), ObjKind::Blob, b"x"),
            Err(SaveError::Io(m)) if m.starts_with("refusing to read or overwrite symlinked path ")));

        // Symlinked recognized entry inside a real evidence directory must be refused by load().
        let target = tmp.path().join("target");
        fs::write(&target, b"abc").unwrap();
        let oid = GitOid::Sha1([0x33; 20]);
        let b3 = raw_b3_hash(b"abc");
        symlink(&target, real_dir.join(object_filename(oid, ObjKind::Blob, &b3))).unwrap();
        assert!(EvidenceIndex::load(&real_dir).unwrap_err().starts_with("refusing symlinked evidence entry "));

        let link_file = tmp.path().join("link_file");
        symlink(&target, &link_file).unwrap();
        let stub = StubHasher::new(|_, _, _, _, _| unreachable!());
        assert!(
            prove_files_with(&stub, ObjectFormat::Sha1, (ObjKind::Blob, &link_file, saved_loc(&link_file)), (ObjKind::Blob, &target, saved_loc(&target)))
                .unwrap_err()
                .starts_with("refusing to read symlinked evidence object ")
        );
    }

    #[test]
    fn proof_needs_the_bytes_git_hashed_to_be_the_bytes_inspected() {
        // The files stay as they were, so the re-inspection after hashing passes: only the check of
        // the hashed stream against the first inspection stands between this and a proof.
        let tmp = TempDirGuard::create("ev-stream").unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"bravo").unwrap();
        let oid = GitOid::Sha1([0x42; 20]);

        let a_path = a.clone();
        let other_digest = StubHasher::new(move |_, _, p, len, raw_blake3| {
            Ok(HashOutcome::Id { oid, len, raw_blake3: if p == a_path { raw_b3_hash(b"other") } else { raw_blake3 } })
        });
        let err = prove_files_with(&other_digest, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &b, saved_loc(&b))).unwrap_err();
        assert_eq!(err, format!("evidence object {} changed while hashing", a.display()));

        let b_path = b.clone();
        let other_length =
            StubHasher::new(move |_, _, p, len, raw_blake3| Ok(HashOutcome::Id { oid, len: if p == b_path { len + 1 } else { len }, raw_blake3 }));
        let err = prove_files_with(&other_length, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &b, saved_loc(&b))).unwrap_err();
        assert_eq!(err, format!("evidence object {} changed while hashing", b.display()));
    }

    #[test]
    fn evidence_file_names_with_another_part_are_not_evidence() {
        let tmp = TempDirGuard::create("ev-names").unwrap();
        let ev = tmp.path().join("evidence");
        let oid = GitOid::Sha1([0x5a; 20]);
        let saved = save_object_bytes(&ev, oid, ObjKind::Blob, b"kept").unwrap().into_inner();
        let name = saved.path.file_name().unwrap().to_str().unwrap().to_owned();
        let watch = watch_filename(GitOid::Sha1([0x6b; 20]), &raw_b3_hash(b"note"));
        assert!(matches!(parse_evidence_filename(&name), Some(ParsedEvidenceName::Object { .. })));
        assert!(matches!(parse_evidence_filename(&watch), Some(ParsedEvidenceName::Watch { .. })));

        // A copy a user or a tool left beside them, with one more part, names no evidence.
        for extra in [format!("{name}-copy"), format!("{watch}-copy")] {
            assert!(parse_evidence_filename(&extra).is_none(), "{extra}");
            fs::write(ev.join(&extra), b"kept").unwrap();
        }
        let index = EvidenceIndex::load(&ev).unwrap();
        assert_eq!(index.watched_oids().copied().collect::<Vec<_>>(), vec![oid]);
        assert_eq!(index.objects_for(&oid).len(), 1);
    }

    #[test]
    fn real_git_hasher_refuses_identical_and_distinguishes_different_objects_in_sha1_and_sha256() {
        let tmp = TempDirGuard::create("ev-real-git").unwrap();
        let ev = tmp.path().join("evidence");
        let hasher = GitHasher::from_system().unwrap();
        let info = hasher.git_info();
        assert!(info.version.starts_with("git version "), "unexpected git_info: {info:?}");

        let a = tmp.path().join("a");
        let a_copy = tmp.path().join("a_copy");
        let b = tmp.path().join("b");
        fs::write(&a, b"hello").unwrap();
        fs::write(&a_copy, b"hello").unwrap();
        fs::write(&b, b"world").unwrap();

        assert_eq!(prove_files(&hasher, ObjectFormat::Sha1, (ObjKind::Blob, &a), (ObjKind::Blob, &a_copy)).unwrap(), ProveOutcome::Identical);

        let want_hello_sha1 = GitOid::from_hex("b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0", ObjectFormat::Sha1).unwrap();
        let want_hello_sha256 = GitOid::from_hex("8aec4e4876f854f688d0ebfc8f37598f38e5fd6903cccc850ca36591175aeb60", ObjectFormat::Sha256).unwrap();
        match prove_files(&hasher, ObjectFormat::Sha1, (ObjKind::Blob, &a), (ObjKind::Blob, &b)).unwrap() {
            ProveOutcome::DifferentIds { first, second } => {
                assert_eq!(first, want_hello_sha1);
                assert_ne!(first, second);
            }
            other => panic!("expected DifferentIds, got {other:?}"),
        }

        match prove_files(&hasher, ObjectFormat::Sha256, (ObjKind::Blob, &a), (ObjKind::Blob, &b)).unwrap() {
            ProveOutcome::DifferentIds { first, second } => {
                assert_eq!(first, want_hello_sha256);
                assert_ne!(first, second);
            }
            other => panic!("expected DifferentIds, got {other:?}"),
        }

        // Cross-kind identical payload bytes ("blob 5\0hello" vs "tree 5\0hello"): hashed by real Git.
        match prove_files(&hasher, ObjectFormat::Sha1, (ObjKind::Blob, &a), (ObjKind::Tree, &a_copy)).unwrap() {
            ProveOutcome::DifferentIds { first, second } => {
                assert_eq!(first, want_hello_sha1);
                assert_ne!(first, second);
            }
            other => panic!("expected DifferentIds for cross-kind identical payload, got {other:?}"),
        }

        // prove_saved never trusts filenames claiming the same OID.
        let fake_oid = GitOid::Sha1([0xee; 20]);
        let s1 = save_object_bytes(&ev, fake_oid, ObjKind::Blob, b"hello").unwrap().into_inner();
        let s2 = save_object_bytes(&ev, fake_oid, ObjKind::Blob, b"world").unwrap().into_inner();
        assert!(matches!(prove_saved(&hasher, &s1, &s2).unwrap(), ProveOutcome::DifferentIds { .. }));

        let s3 = save_object_bytes(&ev, GitOid::Sha256([0xee; 32]), ObjKind::Blob, b"world").unwrap().into_inner();
        assert!(prove_saved(&hasher, &s1, &s3).unwrap_err().contains("different formats"));
    }

    #[test]
    fn standin_hasher_exercises_proof_cross_kind_detector_refusal_scratch_and_file_mutation_guards() {
        let tmp = TempDirGuard::create("ev-stub").unwrap();
        let a = tmp.path().join("obj a");
        let a_copy = tmp.path().join("obj a copy");
        let b = tmp.path().join("obj b");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&a_copy, b"alpha").unwrap();
        fs::write(&b, b"bravo").unwrap();

        let shared_sha1 = GitOid::Sha1([0x42; 20]);
        let always_same = StubHasher::new(move |_, _, _, len, raw_blake3| Ok(HashOutcome::Id { oid: shared_sha1, len, raw_blake3 }));

        // Identical pair rejected before calling hasher.
        assert_eq!(
            prove_files_with(&always_same, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &a_copy, saved_loc(&a_copy))).unwrap(),
            ProveOutcome::Identical
        );
        assert_eq!(always_same.calls.get(), 0);

        // Distinct bytes + equal IDs -> CollisionProof -> exit 4 + PROOF OF A HASH COLLISION.
        let proof = match prove_files_with(&always_same, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &b, saved_loc(&b))).unwrap() {
            ProveOutcome::Proved(p) => p,
            other => panic!("expected Proved, got {other:?}"),
        };
        let proof_err: BoltError = proof.into();
        assert_eq!(proof_err.exit_code(), 4);
        assert!(proof_err.is_proof());
        assert!(!proof_err.is_disagreement());
        let report = proof_err.report();
        assert!(report.starts_with("PROOF OF A HASH COLLISION\n"), "{report}");
        assert!(report.contains("git version 2.56.0; SHA-1: SHA1_DC"), "{report}");
        assert!(report.contains(r"(printf 'blob 5\0'; cat -- '"), "{report}");
        assert!(report.contains("| sha1sum"), "{report}");
        assert!(report.contains("  cmp -- '"), "{report}");
        assert!(report.contains("you hold proof"), "{report}");

        // Cross-kind with identical payload bytes in SHA-256.
        let shared_sha256 = GitOid::Sha256([0x99; 32]);
        let same_256 = StubHasher::new(move |_, _, _, len, raw_blake3| Ok(HashOutcome::Id { oid: shared_sha256, len, raw_blake3 }));
        let cross = match prove_files_with(&same_256, ObjectFormat::Sha256, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Tree, &a_copy, saved_loc(&a_copy)))
            .unwrap()
        {
            ProveOutcome::Proved(p) => p,
            other => panic!("expected Proved for cross-kind, got {other:?}"),
        };
        let cross_report = BoltError::from(cross).report();
        assert!(cross_report.contains("| sha256sum"), "{cross_report}");
        assert!(cross_report.contains("SHA-256: SHA256_BLK"), "{cross_report}");
        assert!(!cross_report.contains("  cmp "), "{cross_report}");
        assert!(cross_report.contains("Their object kinds differ (blob vs tree)"), "{cross_report}");

        // Scratch/unsaved location report: NEVER cites a deleted temp path, emits `git --git-dir ... cat-file`,
        // and warns NOT to prune.
        let scratch_loc = ObjectLocation::UnsavedInRepo { git_dir: PathBuf::from("/var/repo/.git"), oid: shared_sha1, reason: "read-only fs".into() };
        let scratch_proof =
            match prove_files_with(&always_same, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &b, scratch_loc)).unwrap() {
                ProveOutcome::Proved(p) => p,
                other => panic!("expected Proved, got {other:?}"),
            };
        let scratch_report = BoltError::from(scratch_proof).report();
        assert!(!scratch_report.contains(&b.display().to_string()), "must not cite ephemeral scratch path:\n{scratch_report}");
        assert!(scratch_report.contains("[NOT saved to evidence dir: read-only fs"), "{scratch_report}");
        assert!(scratch_report.contains("git --git-dir '/var/repo/.git' cat-file blob"), "{scratch_report}");
        assert!(scratch_report.contains("do NOT prune"), "{scratch_report}");

        // Real file mutation while hashing side 2: side 1 is overwritten on disk during side 2's
        // hash call, and post-hash inspect_pair MUST catch it and refuse to issue CollisionProof.
        let a_mut = tmp.path().join("mut_a");
        let b_mut = tmp.path().join("mut_b");
        fs::write(&a_mut, b"first").unwrap();
        fs::write(&b_mut, b"second").unwrap();
        let a_mut_clone = a_mut.clone();
        let b_mut_clone = b_mut.clone();
        let mutating = StubHasher::new(move |_, _, p, len, raw_blake3| {
            if p == b_mut_clone.as_path() {
                fs::write(&a_mut_clone, b"MUTATED").unwrap();
            }
            Ok(HashOutcome::Id { oid: shared_sha1, len, raw_blake3 })
        });
        assert!(
            prove_files_with(&mutating, ObjectFormat::Sha1, (ObjKind::Blob, &a_mut, saved_loc(&a_mut)), (ObjKind::Blob, &b_mut, saved_loc(&b_mut)))
                .unwrap_err()
                .contains("changed while hashing")
        );

        // Detector refusal recognition and report, plus ranking Proof > DetectorRefused > SeenTwice.
        assert!(is_detector_refusal("fatal: SHA1 COLLISION FOUND WITH b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0 !"));
        assert!(is_detector_refusal("error: SHA-1 appears to be part of a collision attack: abcdef"));
        assert!(!is_detector_refusal("fatal: unable to read input"));

        let detector = StubHasher::new(|_, _, _, _, _| Ok(HashOutcome::DetectorRefused { stderr: "fatal: SHA1 COLLISION FOUND WITH 4242 !".into() }));
        let refusal = match prove_files_with(&detector, ObjectFormat::Sha1, (ObjKind::Blob, &a, saved_loc(&a)), (ObjKind::Blob, &b, saved_loc(&b))).unwrap() {
            ProveOutcome::DetectorRefused(r) => r,
            other => panic!("expected DetectorRefused, got {other:?}"),
        };
        let det_err: BoltError = refusal.into();
        assert_eq!(det_err.exit_code(), 2);
        assert!(det_err.is_disagreement());
        assert!(!det_err.is_proof());
        assert!(det_err.report().starts_with("GIT'S COLLISION DETECTOR REFUSED THESE BYTES\n"));

        // compare_against_saved: a DetectorRefused on an earlier saved side MUST NOT hide a
        // CollisionProof on a subsequent saved side (Proof rank 7 > DetectorRefused rank 6).
        let ev = tmp.path().join("rank_ev");
        let s_det = save_object_bytes(&ev, shared_sha1, ObjKind::Blob, b"det_side").unwrap().into_inner();
        let s_prf = save_object_bytes(&ev, shared_sha1, ObjKind::Blob, b"prf_side").unwrap().into_inner();
        let s_cur = save_object_bytes(&ev, shared_sha1, ObjKind::Blob, b"cur_side").unwrap().into_inner();
        let det_path = s_det.path.clone();
        let mixed = StubHasher::new(move |_, _, p, len, raw_blake3| {
            if p == det_path.as_path() {
                Ok(HashOutcome::DetectorRefused { stderr: "fatal: SHA1 COLLISION FOUND WITH 4242 !".into() })
            } else {
                Ok(HashOutcome::Id { oid: shared_sha1, len, raw_blake3 })
            }
        });
        let best = compare_against_saved_strict(&mixed, &[s_det, s_prf], s_cur.as_saved_candidate(), shared_sha1).unwrap();
        assert_eq!(best.exit_code(), 4, "CollisionProof must outrank earlier DetectorRefused: {best:?}");
        assert!(best.is_proof());

        // Pre-existing distinct pair already in evidence/ is compared by compare_preexisting_pairs
        // even when no searched repository holds that ID.
        let pre_ev = tmp.path().join("pre_ev");
        let _ = save_object_bytes(&pre_ev, shared_sha1, ObjKind::Blob, b"side_one").unwrap();
        let _ = save_object_bytes(&pre_ev, shared_sha1, ObjKind::Blob, b"side_two").unwrap();
        let pre_idx = EvidenceIndex::load(&pre_ev).unwrap();
        let pre_found = compare_preexisting_pairs(&always_same, &pre_idx).unwrap();
        assert_eq!(pre_found.exit_code(), 4, "pre-existing pair in evidence/ must produce exit 4: {pre_found:?}");
        assert!(pre_found.is_proof());
    }

    #[test]
    fn strict_comparison_preserves_exit_4_proof_when_later_pair_errors() {
        let tmp = TempDirGuard::create("ev-strict-keep-proof").unwrap();
        let ev = tmp.path().join("ev");
        let shared = GitOid::Sha1([0x77; 20]);
        let s_good = save_object_bytes(&ev, shared, ObjKind::Blob, b"good_side").unwrap().into_inner();
        let s_bad = save_object_bytes(&ev, shared, ObjKind::Blob, b"bad_side").unwrap().into_inner();
        let s_cur = save_object_bytes(&ev, shared, ObjKind::Blob, b"cur_side").unwrap().into_inner();
        let bad_path = s_bad.path.clone();
        let hasher = StubHasher::new(move |_, _, p, len, raw_blake3| {
            if p == bad_path.as_path() { Err("simulated I/O failure on second file".into()) } else { Ok(HashOutcome::Id { oid: shared, len, raw_blake3 }) }
        });
        let found = compare_against_saved_strict(&hasher, &[s_good, s_bad], s_cur.as_saved_candidate(), shared).unwrap();
        assert_eq!(found.exit_code(), 4, "later comparison error must never discard exit-4 proof: {found:?}");
        assert!(found.is_proof());

        // Tightened SHA1DC refusal matcher rejects unrelated path strings containing "collision attack".
        assert!(is_detector_refusal("fatal: SHA1 COLLISION FOUND WITH 1111 !"));
        assert!(is_detector_refusal("error: sha-1 appears to be part of a collision attack"));
        assert!(!is_detector_refusal("fatal: unable to read '/tmp/collision attack/.git/config': Permission denied"));
    }
}
