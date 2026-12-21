//! Read-only local SHA-1/SHA-256 -> BLAKE3 observation Notebook (`git bolt scan`).
//!
//! Purely read-only toward Git: never modifies `.git/objects`, `.git/config`,
//! commits, or signing keys. Records `GitOid -> (ObjKind, B3Digest)` in a
//! pure-binary 256-way sharded local store (with read-only legacy v1 TSV
//! verification & upgrade) and fails closed with a typed disagreement report
//! if any already-recorded Git object ID ever appears with a different kind
//! or canonical 256-bit BLAKE3 digest.

mod continuity;
mod wal;
pub(crate) use continuity::HookMerge;

use crate::anchor::peel_ref_with_anchors;
use crate::base32::to_crockford_32;
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{VerifySession, verify_ref_commit_in_session};
use crate::error::{BoltError, FailureKind};
use crate::evidence;
use crate::fsutil::{
    FileLock, LockError, atomic_write_new_file, create_unique_temp_file, open_regular_file_opt, parent_or_dot, private_open_options, read_regular_bytes_opt,
    refuse_symlink, sync_dir,
};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, StoreErrorKind};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};

const LEGACY_TSV_HEADER: &str = "# git-bolt-notebook-v1";
const BIN_MAGIC: &[u8; 4] = b"GBNB";
const BIN_VERSION: u8 = 3;
const RETIRED_BIN_VERSION_V2: u8 = 2;
const BIN_PROFILE_ID: &[u8; 4] = b"b31\0";
const BIN_HEADER_LEN: usize = 32; // magic(4) || ver(1) || flags(3) || profile(4) || reserved(4) || n1(8) || n256(8)
const BIN_TRAILER_LEN: usize = 32; // keyed BLAKE3 over header || body
const BIN_TAG_CTX: &str = "git-bolt notebook gbnb v3";
const SHA1_ROW_LEN: usize = 20 + 1 + 32; // 53 B: oid[20] || kind(1) || b31[32]
const SHA256_ROW_LEN: usize = 32 + 1 + 32; // 65 B: oid[32] || kind(1) || b31[32]
const NOTEBOOK_RECOVERY_HINT: &str = " (hint: set GIT_BOLT_NOTEBOOK=<writable-dir>, set GIT_BOLT_NO_NOTEBOOK=1, or run `git bolt disable`)";

const fn kind_to_byte(k: ObjKind) -> Option<u8> {
    match k {
        ObjKind::Blob => Some(1),
        ObjKind::Tree => Some(2),
        ObjKind::Commit => Some(3),
        ObjKind::Tag => None,
    }
}

const fn byte_to_kind(b: u8) -> Option<ObjKind> {
    match b {
        1 => Some(ObjKind::Blob),
        2 => Some(ObjKind::Tree),
        3 | 4 => Some(ObjKind::Commit),
        _ => None,
    }
}

const LEGACY_COMMIT_KIND_BYTE: u8 = 4;

fn with_notebook_hint(err: String) -> String {
    if err.contains("GIT_BOLT_NOTEBOOK") { err } else { format!("{err}{NOTEBOOK_RECOVERY_HINT}") }
}

/// Summary of orphaned `.bolt.tmp.*` files (and leftover legacy `.<xx>.tsv.lock` files)
/// found or swept in a Notebook directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanReport {
    pub count: usize,
    pub bytes: u64,
    pub legacy_locks: usize,
}

/// Summary of `git bolt notebook compact` (`.tsv` -> `.nb` migration, WAL flush, and orphan sweep).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    pub shards_written: usize,
    pub tsv_migrated: usize,
    pub wal_flushed: usize,
    pub orphans_removed: usize,
    pub legacy_locks_removed: usize,
    pub bytes_reclaimed: u64,
    pub total_entries: usize,
}

const ORPHAN_GRACE_SECS: u64 = 60;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BoltTmpKind {
    LockProtected,
    DoctorProbe,
}

/// Strictly match the exact filename grammar produced by `fsutil::create_unique_temp_file`:
/// `.{stem}.bolt.tmp.{pid}.{nanos}.{seq}` where `{pid}`, `{nanos}`, and `{seq}` are ASCII
/// digits only and `{stem}` belongs exclusively to git-bolt's own Notebook temp-file families.
fn classify_bolt_tmp_name(name: &str) -> Option<(BoltTmpKind, u32)> {
    let (prefix, suffix) = name.split_once(".bolt.tmp.")?;
    let stem = prefix.strip_prefix('.')?;
    let mut parts = suffix.split('.');
    let pid_s = parts.next()?;
    let nanos_s = parts.next()?;
    let seq_s = parts.next()?;
    if parts.next().is_some()
        || pid_s.is_empty()
        || nanos_s.is_empty()
        || seq_s.is_empty()
        || !pid_s.bytes().all(|b| b.is_ascii_digit())
        || !nanos_s.bytes().all(|b| b.is_ascii_digit())
        || !seq_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let pid = pid_s.parse::<u32>().ok().filter(|&p| p > 0)?;
    let _ = nanos_s.parse::<u128>().ok()?;
    let _ = seq_s.parse::<u64>().ok()?;
    if stem == "git-bolt-doctor-probe" {
        return Some((BoltTmpKind::DoctorProbe, pid));
    }
    if stem == wal::WAL_FILE || stem == ".bolt-continuity" {
        return Some((BoltTmpKind::LockProtected, pid));
    }
    if let Some(hex) = stem.strip_suffix(".nb").or_else(|| stem.strip_suffix(".tsv"))
        && hex.len() == 2
        && crate::hex::is_lower_hex(hex)
    {
        return Some((BoltTmpKind::LockProtected, pid));
    }
    None
}

fn pid_known_dead(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let proc_root = Path::new("/proc");
        if proc_root.is_dir() {
            return !proc_root.join(pid.to_string()).exists();
        }
    }
    let _ = pid;
    false
}

fn is_stale_unlocked_tmp(meta: &fs::Metadata, pid: u32) -> bool {
    if pid != std::process::id() && pid_known_dead(pid) {
        return true;
    }
    meta.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age.as_secs() >= ORPHAN_GRACE_SECS)
}

/// Read-only scan for orphaned `.bolt.tmp.*` files matching git-bolt's exact temp-file grammar
/// in a Notebook directory (used by `git bolt doctor`). Never follows symlinks and skips fresh
/// (<60s) live-process temp files.
pub(crate) fn scan_orphan_tmp_files(path: &Path) -> Result<OrphanReport, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(OrphanReport::default()),
        Err(e) => return Err(format!("inspect notebook {}: {e}", path.display())),
    };
    if !meta.file_type().is_dir() {
        return Ok(OrphanReport::default());
    }
    let mut rep = OrphanReport::default();
    for entry in fs::read_dir(path).map_err(|e| format!("read notebook dir {}: {e}", path.display()))? {
        let entry = entry.map_err(|e| format!("read notebook dir entry: {e}"))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some((_kind, pid)) = classify_bolt_tmp_name(name) else {
            continue;
        };
        let Ok(m) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !m.file_type().is_file() {
            continue;
        }
        if is_stale_unlocked_tmp(&m, pid) {
            rep.count += 1;
            rep.bytes = rep.bytes.saturating_add(m.len());
        }
    }
    Ok(rep)
}

/// Sweep orphaned `.bolt.tmp.*` files matching git-bolt's exact temp-file grammar while holding
/// `.notebook.lock`. Lock-protected shard/WAL/continuity temp files are provably orphaned whenever
/// `.notebook.lock` is held; unlocked doctor probe temp files require age >= 60s or a dead PID.
fn sweep_orphan_tmp_files_locked(path: &Path) -> OrphanReport {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return OrphanReport::default();
    };
    if !meta.file_type().is_dir() {
        return OrphanReport::default();
    }
    let Ok(rd) = fs::read_dir(path) else {
        return OrphanReport::default();
    };
    let mut rep = OrphanReport::default();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some((kind, pid)) = classify_bolt_tmp_name(name) else {
            continue;
        };
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.file_type().is_file() {
            continue;
        }
        if (kind == BoltTmpKind::LockProtected || is_stale_unlocked_tmp(&m, pid)) && fs::remove_file(&p).is_ok() {
            rep.count += 1;
            rep.bytes = rep.bytes.saturating_add(m.len());
        }
    }
    if rep.count > 0 {
        let _ = sync_dir(path);
    }
    rep
}

/// Match exact legacy v1–v4 per-shard lock filename `.<00..ff>.tsv.lock`, returning `<00..ff>`.
fn legacy_tsv_lock_stem(name: &str) -> Option<&str> {
    let inner = name.strip_prefix('.')?.strip_suffix(".tsv.lock")?;
    (inner.len() == 2 && crate::hex::is_lower_hex(inner)).then_some(inner)
}

/// Count leftover zero-byte legacy `.<00..ff>.tsv.lock` files whose corresponding `<00..ff>.tsv`
/// shard is confirmed absent (`NotFound`), regular non-symlink files only.
pub(crate) fn count_stale_legacy_tsv_locks(path: &Path) -> usize {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.file_type().is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(stem) = legacy_tsv_lock_stem(name) else {
            continue;
        };
        if !matches!(fs::symlink_metadata(path.join(format!("{stem}.tsv"))), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            continue;
        }
        if let Ok(m) = fs::symlink_metadata(entry.path())
            && m.file_type().is_file()
            && m.len() == 0
        {
            count += 1;
        }
    }
    count
}

/// Remove leftover zero-byte legacy `.<00..ff>.tsv.lock` regular non-symlink files while holding
/// `.notebook.lock`, strictly when `<00..ff>.tsv` is confirmed absent (`NotFound`).
fn sweep_stale_legacy_tsv_locks_locked(path: &Path) -> usize {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.file_type().is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(stem) = legacy_tsv_lock_stem(name) else {
            continue;
        };
        if !matches!(fs::symlink_metadata(path.join(format!("{stem}.tsv"))), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            continue;
        }
        let p = entry.path();
        if let Ok(m) = fs::symlink_metadata(&p)
            && m.file_type().is_file()
            && m.len() == 0
            && fs::remove_file(&p).is_ok()
        {
            removed += 1;
        }
    }
    if removed > 0 {
        let _ = sync_dir(path);
    }
    removed
}

/// Return `(wal_entries, wal_compact_threshold)` for a sharded Notebook directory (`(0, threshold)`
/// when `wal.nb` is absent or for single-file Notebooks).
pub(crate) fn wal_stats_at(path: &Path) -> Result<(usize, usize), BoltError> {
    if Notebook::is_single_file_path(path) {
        return Ok((0, wal::WAL_COMPACT_RECORDS));
    }
    let entries = wal::load_wal_opt(path)?.as_ref().map_or(0, Notebook::len);
    Ok((entries, wal::WAL_COMPACT_RECORDS))
}

/// Count unmigrated/overlay legacy `<00..ff>.tsv` shards and their total size in a sharded Notebook dir.
pub(crate) fn count_legacy_tsv_shards(path: &Path) -> (usize, u64) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if !meta.file_type().is_dir() {
        return (0, 0);
    }
    let Ok(rd) = fs::read_dir(path) else {
        return (0, 0);
    };
    let (mut count, mut bytes) = (0usize, 0u64);
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if let Some(stem) = name.strip_suffix(".tsv")
            && stem.len() == 2
            && crate::hex::is_lower_hex(stem)
            && let Ok(m) = fs::symlink_metadata(entry.path())
            && m.file_type().is_file()
        {
            count += 1;
            bytes = bytes.saturating_add(m.len());
        }
    }
    (count, bytes)
}

/// Probe whether the notebook path (directory or flat `.tsv` file) can be written to
/// without modifying any existing notebook data (used by `git bolt doctor`).
pub(crate) fn check_notebook_writable(path: &Path) -> Result<(), String> {
    let probe_dir = if Notebook::is_single_file_path(path) { parent_or_dot(path) } else { path };
    refuse_symlink(path)?;
    // Walk up to the nearest existing ancestor if the notebook directory hasn't been created yet.
    let mut cur = probe_dir;
    while fs::symlink_metadata(cur).is_err() {
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            Some(_) if cur != Path::new(".") => cur = Path::new("."),
            _ => break,
        }
    }
    let meta = fs::metadata(cur).map_err(|e| with_notebook_hint(format!("inspect {}: {e}", cur.display())))?;
    if !meta.is_dir() {
        return Err(with_notebook_hint(format!("{} is not a directory", cur.display())));
    }
    let (probe, f) =
        create_unique_temp_file(cur, "git-bolt-doctor-probe", true).map_err(|e| with_notebook_hint(format!("{} is not writable ({e})", path.display())))?;
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// The Notebook's files: the one flat file, or ALL `<00..ff>.tsv` and `<00..ff>.nb` shards
/// (sorted with `.tsv` before `.nb` for overlay precedence — never dropping twinned `.tsv` files!).
fn notebook_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspect notebook {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked notebook {}", path.display()));
    }
    if meta.file_type().is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut tsv_files = Vec::new();
    let mut nb_files = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| format!("read notebook dir {}: {e}", path.display()))? {
        let p = entry.map_err(|e| format!("read notebook dir entry: {e}"))?.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if let Some(stem) = name.strip_suffix(".nb")
                && stem.len() == 2
                && crate::hex::is_lower_hex(stem)
            {
                nb_files.push(p);
            } else if let Some(stem) = name.strip_suffix(".tsv")
                && stem.len() == 2
                && crate::hex::is_lower_hex(stem)
            {
                tsv_files.push(p);
            }
        }
    }
    tsv_files.sort();
    nb_files.sort();
    tsv_files.extend(nb_files);
    Ok(tsv_files)
}

/// A damaged Notebook file's bytes, safe in a backup beside it. Only `backup_unchanged`
/// makes one and the rewrite takes one, so the rewrite cannot come first.
struct BackedUp(PathBuf);

/// A conflicting Notebook file's exact bytes AND watch notes for every conflicting Git ID,
/// durably saved in `evidence/`. Only `save_conflict_evidence` makes one and
/// `rewrite_without_conflicts` takes one, so the rewrite cannot happen before evidence is saved.
struct ConflictEvidenceSaved {
    snapshot: PathBuf,
    evidence_dir: PathBuf,
}

fn format_conflict_watch_notes(shard_name: &str, snap_label: &str, oid: GitOid, pairs: &BTreeSet<(ObjKind, B3Digest)>) -> Vec<String> {
    let oid_hex = oid.to_hex();
    let limit = crate::evidence::MAX_WATCH_NOTE_BYTES as usize;
    let base_header = format!("set aside conflicting Notebook records\nsource: {shard_name}\nsnapshot: {snap_label}\n");
    let lines: Vec<String> = pairs.iter().map(|(kind, b3)| format!("record: {} {oid_hex} b3:{}\n", kind.as_str(), to_crockford_32(b3))).collect();
    let part_reserve = 32usize;
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_len = base_header.len() + part_reserve;
    for line in lines {
        if !cur.is_empty() && cur_len + line.len() > limit {
            chunks.push(cur);
            cur = Vec::new();
            cur_len = base_header.len() + part_reserve;
        }
        cur_len += line.len();
        cur.push(line);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, body)| {
            let mut note = base_header.clone();
            if total > 1 {
                note.push_str(&format!("part: {}/{total}\n", idx + 1));
            }
            for line in body {
                note.push_str(&line);
            }
            note
        })
        .collect()
}

fn save_conflict_evidence(
    notebook_root: &Path,
    file: &Path,
    raw: &[u8],
    conflicts: &BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>>,
) -> Result<ConflictEvidenceSaved, String> {
    let ev_dir = crate::evidence::evidence_dir_for_notebook(notebook_root);
    let shard_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("notebook");
    let snapshot = crate::evidence::save_notebook_snapshot(&ev_dir, shard_name, raw)?.into_inner();
    let snap_label = snapshot.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot");
    for (&oid, pairs) in conflicts {
        for note in format_conflict_watch_notes(shard_name, snap_label, oid, pairs) {
            crate::evidence::save_watch_note(&ev_dir, oid, &note)?;
        }
    }
    Ok(ConflictEvidenceSaved { snapshot, evidence_dir: ev_dir })
}

/// Copy a damaged Notebook file's bytes, unchanged, to a new file beside it: the first
/// `<name>.damaged-N` that no earlier backup has. The copy and its name are synced before
/// the caller rewrites the original, so a crash between the two leaves the damaged file in
/// place and still refused. A copy that could not be completed is removed.
fn backup_unchanged(file: &Path, raw: &[u8]) -> Result<BackedUp, String> {
    let name = file.file_name().ok_or_else(|| format!("notebook {} has no file name", file.display()))?;
    let mut opts = private_open_options(true);
    opts.create_new(true);
    for n in 1..=9999u32 {
        let mut backup_name = name.to_os_string();
        backup_name.push(format!(".damaged-{n}"));
        let backup = file.with_file_name(backup_name);
        match opts.open(&backup) {
            Ok(mut f) => {
                let written = f.write_all(raw).and_then(|()| f.sync_all()).and_then(|()| sync_dir(parent_or_dot(file)));
                return written.map(|()| BackedUp(backup.clone())).map_err(|e| {
                    let _ = fs::remove_file(&backup);
                    format!("write backup {}: {e}", backup.display())
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create backup {}: {e}", backup.display())),
        }
    }
    Err(format!("{} has 9999 backups already; remove some", file.display()))
}

/// A file's owner and mode as the OS reports them, for a file that cannot be read.
fn owner_and_mode(file: &Path) -> String {
    #[cfg(unix)]
    if let Ok(m) = fs::symlink_metadata(file) {
        use std::os::unix::fs::MetadataExt;
        return format!(" (owner uid {}, mode {:04o})", m.uid(), m.mode() & 0o7777);
    }
    let _ = file;
    String::new()
}

/// Policy for handling a Notebook shard that holds one Git ID under two distinct records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairMode {
    /// Leave conflicting shards unchanged (`Repair::RefusedConflict`).
    Strict,
    /// Save the unchanged shard + watch notes into `evidence/` first, then rewrite the active
    /// shard without the conflicting ID(s) (never guessing a winner).
    SetAsideConflicts,
}

/// What `git bolt doctor --repair` did with one Notebook file that does not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Repair {
    /// Every record that parses is kept in the rewritten file; the damaged file is,
    /// unchanged, at `backup`.
    Repaired { kept: usize, dropped: usize, cause: String, backup: PathBuf },
    /// `--set-aside-conflicts`: unchanged conflicting file and watch notes for every
    /// conflicting Git ID were saved into `evidence_dir` first, then the active file was
    /// rewritten with every non-conflicting parseable record (never guessing a winner).
    ConflictsSetAside { kept: usize, dropped: usize, set_aside: usize, cause: String, evidence_snapshot: PathBuf, evidence_dir: PathBuf },
    /// Left exactly as it was because it holds a Git ID under two records (recoverable with
    /// `--set-aside-conflicts`).
    RefusedConflict(String),
    /// Left exactly as it was for another reason (e.g. unreadable file or failed backup).
    Refused(String),
}

/// Outcome of recording a single `(ObjKind, GitOid) -> B3Digest` observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Added,
    Matched,
}

/// Disagreement between a previously recorded Notebook entry and newly observed bytes for
/// the same Git object ID (either a different BLAKE3 digest or a different Git object kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordMismatch {
    pub recorded_kind: ObjKind,
    pub kind: ObjKind,
    pub oid: GitOid,
    pub recorded: B3Digest,
    pub observed: B3Digest,
}

impl std::fmt::Display for RecordMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.recorded_kind != self.kind {
            write!(f, "Git ID {}: the Notebook recorded a {}, these bytes are a {}", self.oid.to_hex(), self.recorded_kind.as_str(), self.kind.as_str())
        } else {
            write!(
                f,
                "{} {} ({}): the Notebook recorded b3:{}, these bytes have b3:{}",
                self.kind.as_str(),
                self.oid.to_hex(),
                self.oid.format().as_str(),
                to_crockford_32(&self.recorded),
                to_crockford_32(&self.observed),
            )
        }
    }
}

/// Summary of a clean `scan_repo` pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub refs_checked: usize,
    pub commits_checked: usize,
    pub trees_checked: usize,
    pub blobs_checked: usize,
    pub added: usize,
    pub matched: usize,
    pub total_entries: usize,
}

/// Append-only local `GitOid -> (ObjKind, B3Digest)` observation Notebook.
/// Keyed by `GitOid` alone so cross-type OID reuse is unrepresentable by construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    entries: BTreeMap<GitOid, (ObjKind, B3Digest)>,
    /// Commit OIDs whose stored digest is still an un-upgraded legacy v1-v4 H1 digest
    /// (loaded from `# git-bolt-notebook-v1` TSV or preserved across single-file binary
    /// rewrites via kind byte `4` until verified and promoted to canonical H3 on sight).
    legacy_h1_commits: BTreeSet<GitOid>,
}

struct Salvaged {
    kept: Notebook,
    dropped: usize,
    conflicts: BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>>,
    first_conflict: Option<String>,
    cause: String,
}

/// Compared under the writer lock, but not written yet. A hook can still
/// discard this merge and repeat a cold walk when the storage check misses.
enum PreparedWrite {
    None,
    SingleFile(PathBuf, Notebook),
    AppendWal { wal_path: PathBuf, entries: Vec<(ObjKind, GitOid, B3Digest)> },
    CheckpointShards { dir: PathBuf, shards: Vec<(PathBuf, Notebook)>, remove_wal: bool },
}

struct PreparedMerge {
    counts: (usize, usize, usize),
    write: PreparedWrite,
}

impl PreparedMerge {
    pub(super) fn has_writes(&self) -> bool {
        !matches!(self.write, PreparedWrite::None)
    }

    fn save(self) -> Result<(usize, usize, usize), String> {
        match self.write {
            PreparedWrite::None => {}
            PreparedWrite::SingleFile(target, nb) => {
                nb.write_validated(&target)?;
            }
            PreparedWrite::AppendWal { wal_path, entries } => {
                wal::append_frame(&wal_path, &entries).map_err(with_notebook_hint)?;
            }
            PreparedWrite::CheckpointShards { dir, shards, remove_wal } => {
                for (target, nb) in shards {
                    nb.write_validated(&target)?;
                }
                if remove_wal {
                    let wal_path = dir.join(wal::WAL_FILE);
                    match fs::remove_file(&wal_path) {
                        Ok(()) => {
                            sync_dir(&dir).map_err(|e| with_notebook_hint(format!("sync notebook dir {}: {e}", dir.display())))?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(with_notebook_hint(format!("remove compacted WAL {}: {e}", wal_path.display()))),
                    }
                }
                let _ = sweep_orphan_tmp_files_locked(&dir);
            }
        }
        Ok(self.counts)
    }
}

impl Notebook {
    /// Resolve the default sharded notebook directory:
    /// `$GIT_BOLT_NOTEBOOK`, else `$XDG_DATA_HOME/git-bolt/notebook`,
    /// else `$HOME/.local/share/git-bolt/notebook` (on Windows:
    /// `%LOCALAPPDATA%\git-bolt\notebook` or `%USERPROFILE%\.local\share\git-bolt\notebook`).
    ///
    /// Supports a 256-way sharded directory (`<dir>/<00..ff>.tsv`) or a single `.tsv` file.
    /// A merge loads each shard touched by the observations, even if every entry matches.
    /// Return the default `b31` Notebook directory (`<data_dir>/git-bolt/notebook/b31`).
    /// Honors explicit `GIT_BOLT_NOTEBOOK` verbatim when set.
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(p) = env::var_os("GIT_BOLT_NOTEBOOK").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        Ok(Self::legacy_default_path()?.join("b31"))
    }

    /// Return the pre-`b31` (`5.x`) default Notebook directory (`<data_dir>/git-bolt/notebook`),
    /// read strictly read-only by `git bolt migrate` and `git bolt doctor`.
    pub fn legacy_default_path() -> Result<PathBuf, String> {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("git-bolt").join("notebook"));
        }
        #[cfg(windows)]
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("git-bolt").join("notebook"));
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .ok_or_else(|| "cannot determine home directory (set GIT_BOLT_NOTEBOOK or --notebook)".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share").join("git-bolt").join("notebook"))
    }

    /// True if `path` should be treated as a single flat file rather than
    /// a 256-way sharded `<dir>/<00..ff>.nb` directory.
    pub fn is_single_file_path(path: &Path) -> bool {
        if let Ok(meta) = fs::symlink_metadata(path) {
            return meta.file_type().is_file();
        }
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("nb") || e.eq_ignore_ascii_case("tsv"))
    }

    /// Fast header-only entry count across a single-file notebook or a 256-way sharded directory
    /// (including pending WAL records) for `git bolt status`: validates only the 24-byte header +
    /// exact file length of untouched pure-binary `.nb` shards (O(1) per shard instead of
    /// deserializing millions of records), while deduplicating only the tiny subset of `.nb`
    /// shards touched by `wal.nb`. Loads `wal.nb` BEFORE enumerating `.nb` shards so concurrent
    /// compaction (which writes `.nb` strictly before unlinking `wal.nb`) cannot cause undercount.
    pub(crate) fn count_entries_header_fast(path: &Path) -> Result<usize, BoltError> {
        if Self::is_single_file_path(path) {
            return Self::fast_count_file(path);
        }
        let mut errors = Vec::new();
        let mut wal_by_shard: BTreeMap<u8, Notebook> = BTreeMap::new();
        match wal::load_wal_opt(path) {
            Ok(Some(w)) => {
                for (&oid, &(kind, dig)) in &w.entries {
                    let entry = wal_by_shard.entry(oid.as_bytes()[0]).or_default();
                    entry.entries.insert(oid, (kind, dig));
                    if kind == ObjKind::Commit && w.legacy_h1_commits.contains(&oid) {
                        entry.legacy_h1_commits.insert(oid);
                    }
                }
            }
            Ok(None) => {}
            Err(e) => errors.push(e),
        }
        let files = notebook_files(path).map_err(BoltError::own_files)?;
        // When uncompacted legacy `.tsv` shards are present, use full deduplicating load so
        // overlapping or misplaced `.tsv` rows are never double-counted.
        if files.iter().any(|f| f.extension().and_then(|e| e.to_str()) == Some("tsv")) {
            return Self::count_entries_at(path);
        }
        let mut total = 0usize;
        let mut seen_wal_shards = BTreeSet::new();
        for file in files {
            let shard_byte = file.file_stem().and_then(|s| s.to_str()).filter(|s| s.len() == 2).and_then(|s| u8::from_str_radix(s, 16).ok());
            if let Some(b) = shard_byte
                && let Some(w_shard) = wal_by_shard.get(&b)
            {
                seen_wal_shards.insert(b);
                match Self::load(&file) {
                    Ok(mut nb) => {
                        nb.overlay_from(w_shard, &mut errors);
                        total = total.saturating_add(nb.len());
                    }
                    Err(e) => errors.push(e),
                }
            } else {
                match Self::fast_count_file(&file) {
                    Ok(n) => total = total.saturating_add(n),
                    Err(e) => errors.push(e),
                }
            }
        }
        for (b, w_shard) in &wal_by_shard {
            if !seen_wal_shards.contains(b) {
                total = total.saturating_add(w_shard.len());
            }
        }
        if !errors.is_empty() {
            return Err(BoltError::join(errors));
        }
        Ok(total)
    }

    fn fast_count_file(path: &Path) -> Result<usize, BoltError> {
        let Some(mut f) = open_regular_file_opt(path, "notebook").map_err(BoltError::own_files)? else {
            return Ok(0);
        };
        let meta = f.metadata().map_err(|e| BoltError::own_files(format!("fstat notebook {}: {e}", path.display())))?;
        let file_len = usize::try_from(meta.len()).map_err(|_| BoltError::own_files("notebook size exceeds usize"))?;
        if file_len == 0 {
            return Err(BoltError::own_files(format!("notebook {}: empty notebook file", path.display())));
        }
        let mut hdr = [0u8; BIN_HEADER_LEN];
        if file_len >= BIN_HEADER_LEN && f.read_exact(&mut hdr).is_ok() && &hdr[0..4] == BIN_MAGIC {
            if hdr[4] != BIN_VERSION || hdr[5] != 0 || hdr[6] != 0 || hdr[7] != 0 || &hdr[8..12] != BIN_PROFILE_ID || &hdr[12..16] != &[0u8; 4] {
                return Self::load(path).map(|nb| nb.len());
            }
            let n1 = usize::try_from(u64::from_le_bytes(hdr[16..24].try_into().unwrap())).map_err(|_| BoltError::own_files("sha1 count overflow"))?;
            let n256 = usize::try_from(u64::from_le_bytes(hdr[24..32].try_into().unwrap())).map_err(|_| BoltError::own_files("sha256 count overflow"))?;
            let n1_bytes = n1.checked_mul(SHA1_ROW_LEN).ok_or_else(|| BoltError::own_files("sha1 size overflow"))?;
            let n256_bytes = n256.checked_mul(SHA256_ROW_LEN).ok_or_else(|| BoltError::own_files("sha256 size overflow"))?;
            let want = BIN_HEADER_LEN
                .checked_add(n1_bytes)
                .and_then(|v| v.checked_add(n256_bytes))
                .and_then(|v| v.checked_add(BIN_TRAILER_LEN))
                .ok_or_else(|| BoltError::own_files("notebook size overflow"))?;
            if file_len != want {
                return Err(BoltError::own_files(format!("notebook {}: binary length {} does not match header ({want} bytes)", path.display(), file_len)));
            }
            return n1.checked_add(n256).ok_or_else(|| BoltError::own_files("notebook entry count overflow"));
        }
        Self::load(path).map(|nb| nb.len())
    }

    /// Merge `source` into `self` under canonical-over-legacy overlay semantics:
    /// identical rows keep canonical status when either side is canonical, a canonical H3 commit
    /// overrides an earlier legacy H1 commit, and any other disagreement appends `TwoRecords`.
    fn overlay_from(&mut self, source: &Notebook, errors: &mut Vec<BoltError>) {
        for (&oid, &(kind, b3)) in &source.entries {
            let src_legacy = kind == ObjKind::Commit && source.legacy_h1_commits.contains(&oid);
            if let Some(&(prev_kind, prev_b3)) = self.entries.get(&oid) {
                let prev_legacy = prev_kind == ObjKind::Commit && self.legacy_h1_commits.contains(&oid);
                if prev_kind == kind && prev_b3 == b3 {
                    if !src_legacy {
                        self.legacy_h1_commits.remove(&oid);
                    }
                } else if prev_legacy && !src_legacy && kind == ObjKind::Commit {
                    self.legacy_h1_commits.remove(&oid);
                    self.entries.insert(oid, (kind, b3));
                } else if !prev_legacy && src_legacy && prev_kind == ObjKind::Commit {
                    // Canonical H3 entry already recorded in `self` supersedes legacy H1 row.
                } else {
                    errors.push(BoltError::two_records(RecordMismatch { recorded_kind: prev_kind, kind, oid, recorded: prev_b3, observed: b3 }.to_string()));
                }
            } else {
                self.entries.insert(oid, (kind, b3));
                if src_legacy {
                    self.legacy_h1_commits.insert(oid);
                }
            }
        }
    }

    /// Load all logical entries from a single-file Notebook OR a 256-way sharded Notebook
    /// directory (overlaying legacy `<00..ff>.tsv`, canonical `<00..ff>.nb`, and `wal.nb`
    /// in strict precedence order with full cross-file conflict validation).
    pub fn load_dir(path: &Path) -> Result<Self, BoltError> {
        if Self::is_single_file_path(path) {
            return Self::load(path);
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(BoltError::own_files(format!("inspect notebook {}: {e}", path.display()))),
        };
        if meta.file_type().is_symlink() {
            return Err(BoltError::own_files(format!("refusing to read symlinked notebook {}", path.display())));
        }
        let mut combined = Self::default();
        let mut errors = Vec::new();
        let mut tsv_files = Vec::new();
        let mut nb_files = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| BoltError::own_files(format!("read notebook dir {}: {e}", path.display())))? {
            let p = entry.map_err(|e| BoltError::own_files(format!("read notebook dir entry: {e}")))?.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if let Some(stem) = name.strip_suffix(".tsv")
                    && stem.len() == 2
                    && crate::hex::is_lower_hex(stem)
                {
                    tsv_files.push(p);
                } else if let Some(stem) = name.strip_suffix(".nb")
                    && stem.len() == 2
                    && crate::hex::is_lower_hex(stem)
                {
                    nb_files.push(p);
                }
            }
        }
        tsv_files.sort();
        nb_files.sort();
        for file in tsv_files {
            match Self::load(&file) {
                Ok(nb) => combined.overlay_from(&nb, &mut errors),
                Err(e) => errors.push(e),
            }
        }
        for file in nb_files {
            match Self::load(&file) {
                Ok(nb) => combined.overlay_from(&nb, &mut errors),
                Err(e) => errors.push(e),
            }
        }
        match wal::load_wal_opt(path) {
            Ok(Some(w)) => combined.overlay_from(&w, &mut errors),
            Ok(None) => {}
            Err(e) => errors.push(e),
        }
        if !errors.is_empty() {
            return Err(BoltError::join(errors));
        }
        Ok(combined)
    }

    /// Count total logical entries across a single-file notebook or a 256-way sharded directory
    /// with full record-level and cross-file validation (used by `git bolt doctor`).
    /// Returns `Ok(0)` only when the path genuinely does not exist; permission, symlink, or parse
    /// errors fail closed with typed [`BoltError`] (`OwnFiles` exit 3 or `TwoRecords` exit 2).
    pub fn count_entries_at(path: &Path) -> Result<usize, BoltError> {
        Self::load_dir(path).map(|nb| nb.len())
    }

    /// `git bolt doctor --repair [--set-aside-conflicts]`: under the writer lock, repair each
    /// Notebook file that does not load (including `wal.nb`).
    ///
    /// Under [`RepairMode::Strict`], a file holding one Git ID under two records is refused
    /// unchanged (`Repair::RefusedConflict`). Under [`RepairMode::SetAsideConflicts`], the
    /// unchanged shard and watch notes for every conflicting Git ID are first written into
    /// `evidence/` (enforced in types by `ConflictEvidenceSaved`), and then the active file is
    /// rewritten with only the non-conflicting parseable records. Unreadable files are always
    /// refused unchanged.
    pub fn repair_at(path: &Path, mode: RepairMode) -> Result<Vec<(PathBuf, Repair)>, String> {
        Self::repair_and_sweep_at(path, mode).map(|(repairs, _)| repairs)
    }

    /// Same as [`Self::repair_at`], also sweeping orphaned `.bolt.tmp.*` files under `.notebook.lock`.
    pub fn repair_and_sweep_at(path: &Path, mode: RepairMode) -> Result<(Vec<(PathBuf, Repair)>, OrphanReport), String> {
        let single = Self::is_single_file_path(path);
        let wal_path = path.join(wal::WAL_FILE);
        let has_wal = !single && fs::symlink_metadata(&wal_path).is_ok();
        let has_orphans = !single && scan_orphan_tmp_files(path)?.count > 0;
        let has_legacy_locks = !single && count_stale_legacy_tsv_locks(path) > 0;
        if notebook_files(path)?.is_empty() && !has_wal && !has_orphans && !has_legacy_locks {
            // Also check for lock-protected temp files even if younger than 60s when dir exists.
            let dir_has_any_tmp =
                !single && fs::read_dir(path).ok().is_some_and(|rd| rd.flatten().any(|e| e.file_name().to_str().and_then(classify_bolt_tmp_name).is_some()));
            if !dir_has_any_tmp {
                return Ok((Vec::new(), OrphanReport::default()));
            }
        }
        let _lock = Self::write_lock(path, single).map_err(LockError::into_message)?;
        let mut repairs: Vec<(PathBuf, Repair)> =
            notebook_files(path)?.into_iter().filter_map(|file| Self::repair_file(path, &file, mode).map(|repair| (file, repair))).collect();
        if !single
            && fs::symlink_metadata(&wal_path).is_ok()
            && let Some(repair) = Self::repair_wal_file(path, &wal_path, mode)
        {
            repairs.push((wal_path.clone(), repair));
        }
        if !single {
            Self::repair_cross_file_conflicts(path, &wal_path, mode, &mut repairs);
        }
        let mut orphans = if single { OrphanReport::default() } else { sweep_orphan_tmp_files_locked(path) };
        if !single {
            orphans.legacy_locks = sweep_stale_legacy_tsv_locks_locked(path);
        }
        Ok((repairs, orphans))
    }

    /// Detect and repair cross-file conflicts across ALL individually valid Notebook files in a
    /// sharded directory (`.tsv`, `.nb`, and `wal.nb`, including misplaced legacy `.tsv` rows):
    /// - Under `RepairMode::Strict`, refuses unchanged with `Repair::RefusedConflict`.
    /// - Under `RepairMode::SetAsideConflicts`, Phase 1 durably saves unchanged evidence snapshots
    ///   and watch notes for EVERY participating file BEFORE modifying ANY active file (aborting
    ///   cleanly with zero active-file mutations if any evidence write fails), and Phase 2 rewrites
    ///   participating files without silently dropping a conflict from only one side.
    fn repair_cross_file_conflicts(notebook_root: &Path, wal_path: &Path, mode: RepairMode, repairs: &mut Vec<(PathBuf, Repair)>) {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum FileKind {
            LegacyTsv,
            BinaryShard,
            Wal,
        }
        struct LoadedSource {
            path: PathBuf,
            kind: FileKind,
            raw: Vec<u8>,
            nb: Notebook,
        }
        let mut sources: Vec<LoadedSource> = Vec::new();
        if let Ok(files) = notebook_files(notebook_root) {
            for file in files {
                let Ok(Some(raw)) = read_regular_bytes_opt(&file, "notebook") else {
                    continue;
                };
                let Ok(nb) = Self::parse_bytes(&raw) else {
                    continue;
                };
                let kind = if raw.starts_with(b"# git-bolt-notebook-v") { FileKind::LegacyTsv } else { FileKind::BinaryShard };
                sources.push(LoadedSource { path: file, kind, raw, nb });
            }
        }
        if let Ok(Some(raw)) = read_regular_bytes_opt(wal_path, "notebook WAL")
            && let Ok(nb) = wal::parse_wal(&raw)
        {
            sources.push(LoadedSource { path: wal_path.to_path_buf(), kind: FileKind::Wal, raw, nb });
        }
        if sources.len() < 2 {
            return;
        }

        // Collect every OID's observations across all participating files using the exact
        // symmetric canonical-over-legacy compatibility rule from `overlay_from`.
        let mut per_oid: BTreeMap<GitOid, Vec<(usize, ObjKind, B3Digest, bool)>> = BTreeMap::new();
        for (idx, src) in sources.iter().enumerate() {
            for (&oid, &(kind, dig)) in &src.nb.entries {
                let is_legacy = kind == ObjKind::Commit && src.nb.legacy_h1_commits.contains(&oid);
                per_oid.entry(oid).or_default().push((idx, kind, dig, is_legacy));
            }
        }

        let mut conflicted_oids: BTreeMap<GitOid, (BTreeSet<usize>, BTreeSet<(ObjKind, B3Digest)>)> = BTreeMap::new();
        let mut first_conflict: Option<(PathBuf, PathBuf, String)> = None;
        for (oid, obs) in per_oid {
            if obs.len() < 2 {
                continue;
            }
            let mut has_conflict = false;
            'pairs: for i in 0..obs.len() {
                for j in (i + 1)..obs.len() {
                    let (idx_a, ka, da, la) = obs[i];
                    let (idx_b, kb, db, lb) = obs[j];
                    let compatible = (ka == kb && da == db) || (la && !lb && kb == ObjKind::Commit) || (!la && lb && ka == ObjKind::Commit);
                    if !compatible {
                        has_conflict = true;
                        if first_conflict.is_none() {
                            first_conflict = Some((
                                sources[idx_b].path.clone(),
                                sources[idx_a].path.clone(),
                                RecordMismatch { recorded_kind: ka, kind: kb, oid, recorded: da, observed: db }.to_string(),
                            ));
                        }
                        break 'pairs;
                    }
                }
            }
            if has_conflict {
                let file_idxs: BTreeSet<usize> = obs.iter().map(|&(idx, ..)| idx).collect();
                let pairs: BTreeSet<(ObjKind, B3Digest)> = obs.iter().map(|&(_, k, d, _)| (k, d)).collect();
                conflicted_oids.insert(oid, (file_idxs, pairs));
            }
        }
        if conflicted_oids.is_empty() {
            return;
        }
        if mode == RepairMode::Strict {
            let (p_b, p_a, msg) = first_conflict.expect("non-empty conflicts always records first_conflict");
            repairs.push((p_b.clone(), Repair::RefusedConflict(format!("notebook {} vs {}: {msg}", p_b.display(), p_a.display()))));
            return;
        }

        // Group conflicts by participating file index.
        let mut per_file_conflicts: BTreeMap<usize, BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>>> = BTreeMap::new();
        for (&oid, (idxs, pairs)) in &conflicted_oids {
            for &idx in idxs {
                per_file_conflicts.entry(idx).or_default().insert(oid, pairs.clone());
            }
        }
        let cause = if conflicted_oids.len() == 1 {
            "conflicting records across Notebook files for one Git ID".to_owned()
        } else {
            "conflicting records across Notebook files for multiple Git IDs".to_owned()
        };

        // Phase 1: Save unchanged evidence snapshots + watch notes for EVERY participating file
        // BEFORE mutating any active file. Abort completely if any evidence save fails.
        let mut saved_all: Vec<(usize, ConflictEvidenceSaved, BTreeSet<GitOid>)> = Vec::new();
        for (&idx, conflicts) in &per_file_conflicts {
            match save_conflict_evidence(notebook_root, &sources[idx].path, &sources[idx].raw, conflicts) {
                Ok(saved) => saved_all.push((idx, saved, conflicts.keys().copied().collect())),
                Err(e) => {
                    repairs.push((sources[idx].path.clone(), Repair::Refused(e)));
                    return;
                }
            }
        }

        // Phase 2: Rewrite non-WAL shards first; if any shard fails to rewrite, exclude its OIDs
        // from WAL removal so a failed shard rewrite never silently drops the WAL side alone.
        let mut blocked_oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut wal_entry: Option<(usize, ConflictEvidenceSaved, BTreeSet<GitOid>)> = None;
        for (idx, saved, oids) in saved_all {
            if sources[idx].kind == FileKind::Wal {
                wal_entry = Some((idx, saved, oids));
                continue;
            }
            let set_aside = oids.len();
            let src = &mut sources[idx];
            for oid in &oids {
                src.nb.entries.remove(oid);
                src.nb.legacy_h1_commits.remove(oid);
            }
            let as_tsv = src.kind == FileKind::LegacyTsv;
            let repair = match src.nb.rewrite_without_conflicts(&src.path, saved, as_tsv) {
                Ok((evidence_snapshot, evidence_dir)) => {
                    Repair::ConflictsSetAside { kept: src.nb.len(), dropped: 0, set_aside, cause: cause.clone(), evidence_snapshot, evidence_dir }
                }
                Err(e) => {
                    blocked_oids.extend(oids);
                    Repair::Refused(e)
                }
            };
            repairs.push((src.path.clone(), repair));
        }

        if let Some((idx, saved, oids)) = wal_entry {
            let src = &mut sources[idx];
            let removable: Vec<GitOid> = oids.into_iter().filter(|oid| !blocked_oids.contains(oid)).collect();
            if removable.is_empty() {
                repairs.push((
                    src.path.clone(),
                    Repair::Refused(format!("notebook {}: left unchanged because conflicting shard rewrite failed", src.path.display())),
                ));
                return;
            }
            let set_aside = removable.len();
            for oid in &removable {
                src.nb.entries.remove(oid);
                src.nb.legacy_h1_commits.remove(oid);
            }
            let repair = match wal::rewrite_wal(&src.path, &src.nb) {
                Ok(()) => Repair::ConflictsSetAside {
                    kept: src.nb.len(),
                    dropped: 0,
                    set_aside,
                    cause,
                    evidence_snapshot: saved.snapshot,
                    evidence_dir: saved.evidence_dir,
                },
                Err(e) => Repair::Refused(e),
            };
            repairs.push((src.path.clone(), repair));
        }
    }

    fn repair_wal_file(notebook_root: &Path, wal_path: &Path, mode: RepairMode) -> Option<Repair> {
        let read = read_regular_bytes_opt(wal_path, "notebook WAL").and_then(|raw| raw.ok_or_else(|| format!("notebook {} is gone", wal_path.display())));
        let raw = match read {
            Ok(raw) => raw,
            Err(e) => return Some(Repair::Refused(format!("{e}{}", owner_and_mode(wal_path)))),
        };
        if wal::parse_wal(&raw).is_ok() {
            return None;
        }
        if let Some(why) = wal::has_unsupported_future_frame(&raw) {
            return Some(Repair::Refused(format!("notebook {}: {why}", wal_path.display())));
        }
        let salvaged = wal::salvage_wal(&raw);
        if salvaged.conflicts.is_empty() {
            return Some(match backup_unchanged(wal_path, &raw).and_then(|backup| wal::rewrite_wal(wal_path, &salvaged.kept).map(|()| backup.0)) {
                Ok(backup) => Repair::Repaired { kept: salvaged.kept.len(), dropped: salvaged.dropped, cause: salvaged.cause, backup },
                Err(e) => Repair::Refused(e),
            });
        }
        if mode == RepairMode::Strict {
            let conflict = salvaged.first_conflict.expect("non-empty conflicts always records first_conflict");
            return Some(Repair::RefusedConflict(format!("notebook {}: {conflict}", wal_path.display())));
        }
        let set_aside = salvaged.conflicts.len();
        Some(
            match save_conflict_evidence(notebook_root, wal_path, &raw, &salvaged.conflicts)
                .and_then(|saved| wal::rewrite_wal(wal_path, &salvaged.kept).map(|()| (saved.snapshot, saved.evidence_dir)))
            {
                Ok((evidence_snapshot, evidence_dir)) => Repair::ConflictsSetAside {
                    kept: salvaged.kept.len(),
                    dropped: salvaged.dropped,
                    set_aside,
                    cause: salvaged.cause,
                    evidence_snapshot,
                    evidence_dir,
                },
                Err(e) => Repair::Refused(e),
            },
        )
    }

    /// `git bolt notebook compact`: under `.notebook.lock`, fold pending `wal.nb` records and all
    /// legacy `<00..ff>.tsv` shards losslessly into pure-binary `<00..ff>.nb` shards (preserving
    /// un-upgraded legacy H1 commit rows with kind byte `4` so they continue verifying and
    /// auto-promoting on sight), durably writing every updated `.nb` shard *before* unlinking
    /// migrated `.tsv` files and `wal.nb`, and sweeping orphaned `.bolt.tmp.*` files.
    pub fn compact_at(path: &Path) -> Result<CompactReport, BoltError> {
        if Self::is_single_file_path(path) {
            return Err(BoltError::policy(format!(
                "{} is a single-file Notebook; `git bolt notebook compact` applies to 256-way sharded Notebook directories",
                path.display()
            )));
        }
        refuse_symlink(path).map_err(BoltError::own_files)?;
        if matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            return Ok(CompactReport::default());
        }
        let _lock = Self::write_lock(path, false).map_err(LockError::into_bolt_error)?;
        let prior_trail = continuity::load_trail_opt(path);

        let wal_path = path.join(wal::WAL_FILE);
        let wal_bytes = fs::symlink_metadata(&wal_path).ok().filter(|m| m.file_type().is_file()).map_or(0, |m| m.len());
        let wal_nb = wal::load_wal_opt(path)?;
        let wal_flushed = wal_nb.as_ref().map_or(0, Notebook::len);

        let mut wal_by_shard: BTreeMap<u8, Notebook> = BTreeMap::new();
        if let Some(ref w) = wal_nb {
            for (&oid, &(kind, dig)) in &w.entries {
                let entry = wal_by_shard.entry(oid.as_bytes()[0]).or_default();
                entry.entries.insert(oid, (kind, dig));
                if kind == ObjKind::Commit && w.legacy_h1_commits.contains(&oid) {
                    entry.legacy_h1_commits.insert(oid);
                }
            }
        }

        // Collect & sort legacy `.tsv` paths BEFORE loading so conflict errors and overlay
        // behavior are 100% deterministic across filesystems.
        let mut raw_tsv_paths: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| BoltError::own_files(format!("read notebook dir {}: {e}", path.display())))? {
            let entry = entry.map_err(|e| BoltError::own_files(format!("read notebook dir entry: {e}")))?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(stem) = name.strip_suffix(".tsv")
                && stem.len() == 2
                && crate::hex::is_lower_hex(stem)
            {
                raw_tsv_paths.push(entry.path());
            }
        }
        raw_tsv_paths.sort();

        let mut tsv_paths: Vec<(PathBuf, u64)> = Vec::new();
        let mut tsv_by_shard: BTreeMap<u8, Notebook> = BTreeMap::new();
        let mut errors = Vec::new();
        for p in raw_tsv_paths {
            refuse_symlink(&p).map_err(BoltError::own_files)?;
            let m = fs::symlink_metadata(&p).map_err(|e| BoltError::own_files(format!("stat {}: {e}", p.display())))?;
            if !m.file_type().is_file() {
                return Err(BoltError::own_files(format!("refusing non-regular legacy shard {}", p.display())));
            }
            match Self::load(&p) {
                Ok(tsv) => {
                    // Repartition strictly by each record's true OID first byte `oid.as_bytes()[0]`
                    // so even misplaced rows in legacy `.tsv` shards land in the right `.nb` shard.
                    for (&oid, &(kind, dig)) in &tsv.entries {
                        let mut single = Notebook::default();
                        single.entries.insert(oid, (kind, dig));
                        if kind == ObjKind::Commit && tsv.legacy_h1_commits.contains(&oid) {
                            single.legacy_h1_commits.insert(oid);
                        }
                        tsv_by_shard.entry(oid.as_bytes()[0]).or_default().overlay_from(&single, &mut errors);
                    }
                    tsv_paths.push((p, m.len()));
                }
                Err(e) => errors.push(e),
            }
        }

        let mut touched_shards: BTreeSet<u8> = wal_by_shard.keys().copied().collect();
        touched_shards.extend(tsv_by_shard.keys().copied());

        // Validation & merge pass in memory BEFORE modifying any file on disk, reusing the single
        // `overlay_from` precedence rule (`.tsv` < `.nb` < `wal.nb`, canonical always winning
        // symmetrically over legacy H1 commits).
        let mut planned_writes: Vec<(PathBuf, Notebook, u64)> = Vec::new();
        for b in &touched_shards {
            let nb_path = path.join(format!("{b:02x}.nb"));
            let old_nb_bytes = fs::symlink_metadata(&nb_path).ok().filter(|m| m.file_type().is_file()).map_or(0, |m| m.len());
            let mut merged = tsv_by_shard.remove(b).unwrap_or_default();
            match Self::load(&nb_path) {
                Ok(nb) => merged.overlay_from(&nb, &mut errors),
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            }
            if let Some(w_shard) = wal_by_shard.get(b) {
                merged.overlay_from(w_shard, &mut errors);
            }
            if let Err(e) = merged.validate_serializable() {
                errors.push(BoltError::policy(e));
                continue;
            }
            planned_writes.push((nb_path, merged, old_nb_bytes));
        }
        if !errors.is_empty() {
            return Err(BoltError::join(errors));
        }

        // Durable write pass: persist every updated `<xx>.nb` shard (each with file + dir fsync
        // on Unix) BEFORE removing migrated `.tsv` files or `wal.nb`.
        let mut net_nb_growth: i128 = 0;
        let shards_written = planned_writes.len();
        for (nb_path, nb, old_bytes) in planned_writes {
            nb.write_validated(&nb_path).map_err(BoltError::own_files)?;
            let new_bytes = fs::symlink_metadata(&nb_path).ok().map_or(old_bytes, |m| m.len());
            net_nb_growth += i128::from(new_bytes) - i128::from(old_bytes);
        }

        let mut raw_removed: u64 = 0;
        let mut tsv_migrated = 0usize;
        for (tsv_path, sz) in tsv_paths {
            fs::remove_file(&tsv_path).map_err(|e| BoltError::own_files(format!("remove migrated legacy shard {}: {e}", tsv_path.display())))?;
            raw_removed = raw_removed.saturating_add(sz);
            tsv_migrated += 1;
        }
        if wal_nb.is_some() {
            match fs::remove_file(&wal_path) {
                Ok(()) => raw_removed = raw_removed.saturating_add(wal_bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(BoltError::own_files(format!("remove compacted WAL {}: {e}", wal_path.display()))),
            }
        }
        if shards_written > 0 || tsv_migrated > 0 || wal_nb.is_some() {
            sync_dir(path).map_err(|e| BoltError::own_files(format!("sync notebook dir {}: {e}", path.display())))?;
        }

        let orphans = sweep_orphan_tmp_files_locked(path);
        let legacy_locks_removed = sweep_stale_legacy_tsv_locks_locked(path);
        raw_removed = raw_removed.saturating_add(orphans.bytes);
        let bytes_reclaimed = u64::try_from((i128::from(raw_removed) - net_nb_growth).max(0)).unwrap_or(0);

        if shards_written > 0 || tsv_migrated > 0 || wal_nb.is_some() {
            continuity::advance_after_compaction(path, prior_trail);
        }

        let total_entries = Self::count_entries_header_fast(path)?;
        Ok(CompactReport { shards_written, tsv_migrated, wal_flushed, orphans_removed: orphans.count, legacy_locks_removed, bytes_reclaimed, total_entries })
    }

    /// `None` for a file that loads. The file is read once, and that one snapshot is
    /// judged, backed up/saved, and salvaged: no file is rewritten on the word of an earlier read.
    fn repair_file(notebook_root: &Path, file: &Path, mode: RepairMode) -> Option<Repair> {
        let read = read_regular_bytes_opt(file, "notebook").and_then(|raw| raw.ok_or_else(|| format!("notebook {} is gone", file.display())));
        let raw = match read {
            Ok(raw) => raw,
            Err(e) => return Some(Repair::Refused(format!("{e}{}", owner_and_mode(file)))),
        };
        if Self::parse_bytes(&raw).is_ok() {
            return None;
        }
        // Refuse to repair unrecognized binary header version/reserved flags or future TSV format.
        let is_binary = raw.len() >= 4 && &raw[0..4] == BIN_MAGIC;
        if is_binary {
            if raw.len() >= 5 && raw[4] == RETIRED_BIN_VERSION_V2 {
                return Some(Repair::Refused(format!(
                    "notebook {}: retired GBNB v2 Notebook (pre-b31); run `git bolt migrate` to migrate to notebook/b31/",
                    file.display()
                )));
            }
            if raw.len() >= 5 && raw[4] != BIN_VERSION {
                return Some(Repair::Refused(format!(
                    "notebook {}: unsupported binary Notebook version {}; upgrade git-bolt before repairing",
                    file.display(),
                    raw[4]
                )));
            }
            if raw.len() >= 8 && (raw[5] != 0 || raw[6] != 0 || raw[7] != 0) {
                return Some(Repair::Refused(format!("notebook {}: non-zero reserved binary header flags; refusing to rewrite", file.display(),)));
            }
            if raw.len() >= 16 && (&raw[8..12] != BIN_PROFILE_ID || &raw[12..16] != &[0u8; 4]) {
                return Some(Repair::Refused(format!("notebook {}: unsupported binary Notebook profile ID; refusing to rewrite", file.display())));
            }
            if raw.len() >= BIN_HEADER_LEN {
                let n1 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap()));
                let n256 = usize::try_from(u64::from_le_bytes(raw[24..32].try_into().unwrap()));
                let expected = n1
                    .ok()
                    .and_then(|a| a.checked_mul(SHA1_ROW_LEN))
                    .and_then(|b1| n256.ok().and_then(|b| b.checked_mul(SHA256_ROW_LEN)).and_then(|b2| b1.checked_add(b2)));
                let body_len = raw.len() - BIN_HEADER_LEN;
                let max_with_trailer = expected.and_then(|e| e.checked_add(BIN_TRAILER_LEN));
                if max_with_trailer.is_none_or(|exp| body_len > exp) {
                    return Some(Repair::Refused(format!(
                        "notebook {}: binary header record counts do not frame the file body safely; refusing to rewrite",
                        file.display(),
                    )));
                }
                // CRITICAL: never silently re-MAC a full-length GBNB v3 shard whose keyed BLAKE3 checksum failed!
                if let Some(exact_total) = max_with_trailer
                    && body_len == exact_total
                {
                    let payload_end = raw.len() - BIN_TRAILER_LEN;
                    let expected_tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &raw[..payload_end]);
                    if raw[payload_end..] != expected_tag {
                        return Some(Repair::Refused(format!(
                            "notebook {}: binary BLAKE3 checksum mismatch (corrupted shard); refusing to re-seal unverified records — move aside and re-run `git bolt scan`",
                            file.display(),
                        )));
                    }
                }
            }
        }
        if let Some(first_line) = raw.split(|&b| b == b'\n').next().and_then(|b| std::str::from_utf8(b).ok()).map(|l| l.strip_suffix('\r').unwrap_or(l))
            && first_line.starts_with("# git-bolt-notebook-v")
            && first_line != LEGACY_TSV_HEADER
        {
            return Some(Repair::Refused(format!(
                "notebook {}: unsupported future format header {:?}; upgrade git-bolt before repairing",
                file.display(),
                sanitize_for_tty(first_line)
            )));
        }
        let salvaged = Self::salvage(&raw);
        // Preserve legacy TSV format when repairing a genuine legacy TSV file so un-upgraded H1
        // commit records stay readable as legacy TSV (emptied 0-byte or binary files stay GBNB v2).
        let write_as_tsv =
            raw.starts_with(b"# git-bolt-notebook-v") || file.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("tsv"));
        if salvaged.conflicts.is_empty() {
            return Some(match backup_unchanged(file, &raw).and_then(|backup| salvaged.kept.rewrite(file, backup, write_as_tsv)) {
                Ok(backup) => Repair::Repaired { kept: salvaged.kept.len(), dropped: salvaged.dropped, cause: salvaged.cause, backup },
                Err(e) => Repair::Refused(e),
            });
        }
        if mode == RepairMode::Strict {
            let conflict = salvaged.first_conflict.expect("non-empty conflicts always records first_conflict");
            return Some(Repair::RefusedConflict(format!("notebook {}: {conflict}", file.display())));
        }
        let set_aside = salvaged.conflicts.len();
        Some(
            match save_conflict_evidence(notebook_root, file, &raw, &salvaged.conflicts)
                .and_then(|saved| salvaged.kept.rewrite_without_conflicts(file, saved, write_as_tsv))
            {
                Ok((evidence_snapshot, evidence_dir)) => Repair::ConflictsSetAside {
                    kept: salvaged.kept.len(),
                    dropped: salvaged.dropped,
                    set_aside,
                    cause: salvaged.cause,
                    evidence_snapshot,
                    evidence_dir,
                },
                Err(e) => Repair::Refused(e),
            },
        )
    }

    fn rewrite(&self, file: &Path, backup: BackedUp, as_legacy_tsv: bool) -> Result<PathBuf, String> {
        let res = if as_legacy_tsv { self.write_legacy_tsv(file) } else { self.save(file) };
        res.map(|()| backup.0)
    }

    fn rewrite_without_conflicts(&self, file: &Path, saved: ConflictEvidenceSaved, as_legacy_tsv: bool) -> Result<(PathBuf, PathBuf), String> {
        let res = if as_legacy_tsv { self.write_legacy_tsv(file) } else { self.save(file) };
        res.map(|()| (saved.snapshot, saved.evidence_dir))
    }

    fn two_records(&self, pos: usize, kind: ObjKind, oid: GitOid, b3: B3Digest) -> String {
        let (first_kind, first_b3) = self.entries[&oid];
        let id = oid.to_hex();
        format!(
            "record {pos}: one Git ID under two records: {} {id} b3:{} and {} {id} b3:{}",
            first_kind.as_str(),
            to_crockford_32(&first_b3),
            kind.as_str(),
            to_crockford_32(&b3)
        )
    }

    /// Single-pass salvage of a damaged or conflicting Notebook file (pure-binary v2 or legacy TSV):
    /// keeps every non-conflicting parseable record, collects all distinct records for any conflicting
    /// Git ID (never guessing a winner), counts dropped records, and describes the damage.
    fn salvage(raw: &[u8]) -> Salvaged {
        if raw.len() >= 4 && &raw[0..4] == BIN_MAGIC {
            return Self::salvage_binary(raw);
        }
        Self::salvage_legacy_tsv(raw)
    }

    fn salvage_binary(raw: &[u8]) -> Salvaged {
        let mut nb = Self::default();
        let mut conflicts: BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>> = BTreeMap::new();
        let mut first_conflict: Option<String> = None;
        let mut dropped = 0usize;
        let mut seen = Vec::new();

        if raw.len() < BIN_HEADER_LEN {
            return Salvaged { kept: nb, dropped: 0, conflicts, first_conflict, cause: "truncated binary header".into() };
        }
        if raw[4] != BIN_VERSION || raw[5] != 0 || raw[6] != 0 || raw[7] != 0 || &raw[8..12] != BIN_PROFILE_ID || &raw[12..16] != &[0u8; 4] {
            seen.push("invalid binary header fields");
        }
        let n1 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap())).unwrap_or(usize::MAX);
        let n256 = usize::try_from(u64::from_le_bytes(raw[24..32].try_into().unwrap())).unwrap_or(usize::MAX);
        let expected_body = n1.saturating_mul(SHA1_ROW_LEN).saturating_add(n256.saturating_mul(SHA256_ROW_LEN));
        let exact_total = BIN_HEADER_LEN.checked_add(expected_body).and_then(|v| v.checked_add(BIN_TRAILER_LEN));
        let body_end = if exact_total == Some(raw.len()) { raw.len() - BIN_TRAILER_LEN } else { raw.len() };
        let body = &raw[BIN_HEADER_LEN..body_end];
        let want1 = n1.saturating_mul(SHA1_ROW_LEN);
        let sha1_slice = &body[..body.len().min(want1)];
        let sha256_slice = if body.len() > want1 { &body[want1..] } else { &[] };

        let mut ingest = |oid: GitOid, kind: ObjKind, is_legacy: bool, b3: B3Digest, pos: usize| {
            if let Some(pairs) = conflicts.get_mut(&oid) {
                pairs.insert((kind, b3));
            } else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
                if (prev_kind, prev_b3) != (kind, b3) {
                    if first_conflict.is_none() {
                        first_conflict = Some(nb.two_records(pos, kind, oid, b3));
                    }
                    nb.entries.remove(&oid);
                    nb.legacy_h1_commits.remove(&oid);
                    let mut set = BTreeSet::new();
                    set.insert((prev_kind, prev_b3));
                    set.insert((kind, b3));
                    conflicts.insert(oid, set);
                } else if !is_legacy {
                    nb.legacy_h1_commits.remove(&oid);
                }
            } else {
                nb.entries.insert(oid, (kind, b3));
                if is_legacy && kind == ObjKind::Commit {
                    nb.legacy_h1_commits.insert(oid);
                }
            }
        };

        let mut rec_idx = 0usize;
        for chunk in sha1_slice.chunks(SHA1_ROW_LEN) {
            rec_idx += 1;
            if chunk.len() < SHA1_ROW_LEN {
                dropped += 1;
                seen.push("truncated trailing SHA-1 record");
                break;
            }
            if let (Ok(oid), Some(kind)) = (GitOid::from_bytes(&chunk[..20], ObjectFormat::Sha1), byte_to_kind(chunk[20])) {
                let mut b3 = [0u8; 32];
                b3.copy_from_slice(&chunk[21..53]);
                ingest(oid, kind, chunk[20] == LEGACY_COMMIT_KIND_BYTE, b3, rec_idx);
            } else {
                dropped += 1;
            }
        }
        let max256_bytes = n256.saturating_mul(SHA256_ROW_LEN);
        for chunk in sha256_slice[..sha256_slice.len().min(max256_bytes)].chunks(SHA256_ROW_LEN) {
            rec_idx += 1;
            if chunk.len() < SHA256_ROW_LEN {
                dropped += 1;
                seen.push("truncated trailing SHA-256 record");
                break;
            }
            if let (Ok(oid), Some(kind)) = (GitOid::from_bytes(&chunk[..32], ObjectFormat::Sha256), byte_to_kind(chunk[32])) {
                let mut b3 = [0u8; 32];
                b3.copy_from_slice(&chunk[33..65]);
                ingest(oid, kind, chunk[32] == LEGACY_COMMIT_KIND_BYTE, b3, rec_idx);
            } else {
                dropped += 1;
            }
        }
        let expected_body = want1.saturating_add(max256_bytes);
        if body.len() != expected_body && seen.is_empty() {
            seen.push("binary length does not match header record counts");
        }
        if conflicts.len() == 1 {
            seen.push("conflicting records for one Git ID");
        } else if conflicts.len() > 1 {
            seen.push("conflicting records for multiple Git IDs");
        }
        if seen.is_empty() {
            seen.push("unsorted or duplicate binary records");
        }
        Salvaged { kept: nb, dropped, conflicts, first_conflict, cause: seen.join(", ") }
    }

    fn salvage_legacy_tsv(raw: &[u8]) -> Salvaged {
        let mut nb = Self::default();
        let mut conflicts: BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>> = BTreeMap::new();
        let mut first_conflict: Option<String> = None;
        let (mut dropped, mut header, mut last_dropped) = (0usize, false, false);
        for (i, bytes) in raw.split(|&b| b == b'\n').enumerate() {
            let lineno = i + 1;
            let line = std::str::from_utf8(bytes).map(|l| l.strip_suffix('\r').unwrap_or(l));
            if lineno == 1 && line == Ok(LEGACY_TSV_HEADER) {
                header = true;
                continue;
            }
            last_dropped = false;
            match line.map_err(|_| String::new()).and_then(|l| Self::parse_record(lineno, l)) {
                Ok(None) => {}
                Ok(Some((kind, oid, b3))) => {
                    if let Some(pairs) = conflicts.get_mut(&oid) {
                        pairs.insert((kind, b3));
                    } else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
                        if (prev_kind, prev_b3) != (kind, b3) {
                            if first_conflict.is_none() {
                                first_conflict = Some(nb.two_records(lineno, kind, oid, b3));
                            }
                            nb.entries.remove(&oid);
                            let mut set = BTreeSet::new();
                            set.insert((prev_kind, prev_b3));
                            set.insert((kind, b3));
                            conflicts.insert(oid, set);
                        }
                    } else {
                        nb.entries.insert(oid, (kind, b3));
                        if kind == ObjKind::Commit {
                            nb.legacy_h1_commits.insert(oid);
                        }
                    }
                }
                Err(_) => {
                    dropped += 1;
                    last_dropped = true;
                }
            }
        }
        let mut seen = Vec::new();
        if raw.is_empty() {
            seen.push("an empty file");
        } else if !header {
            seen.push("no header line");
        }
        if last_dropped {
            seen.push("its last line cut short");
        }
        if dropped > usize::from(last_dropped) {
            seen.push("lines that are no record");
        }
        if conflicts.len() == 1 {
            seen.push("conflicting records for one Git ID");
        } else if conflicts.len() > 1 {
            seen.push("conflicting records for multiple Git IDs");
        }
        Salvaged { kept: nb, dropped, conflicts, first_conflict, cause: seen.join(", ") }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        self.entries.iter().map(|(&oid, &(kind, dig))| (kind, oid, dig))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, kind: ObjKind, oid: &GitOid) -> Option<B3Digest> {
        self.entries.get(oid).and_then(|&(k, d)| (k == kind).then_some(d))
    }

    /// Zero-map binary scan of local Notebook file(s) for commit records matching `fmt`
    /// whose 32-byte H3 digest lies in `[lo, hi]` inclusive (used as a zero-config local lookup
    /// fallback when `refs/bolt/index` is absent or missing a commit). Scans raw binary rows
    /// directly without constructing a `BTreeMap` (O(1) memory per shard) while still enforcing
    /// strict ascending OID order and valid kind bytes inline.
    pub(crate) fn find_commits_by_b3_range(path: &Path, fmt: ObjectFormat, lo: [u8; 32], hi: [u8; 32]) -> Result<Vec<(B3Digest, GitOid)>, BoltError> {
        let mut found = Vec::new();
        let commit_byte = kind_to_byte(ObjKind::Commit).unwrap();
        for file in notebook_files(path).map_err(BoltError::own_files)? {
            let Some(raw) = read_regular_bytes_opt(&file, "notebook").map_err(BoltError::own_files)? else {
                continue;
            };
            if raw.len() >= BIN_HEADER_LEN && &raw[0..4] == BIN_MAGIC {
                let (n1, _n256, bytes1) = Self::validate_binary_header(&raw).map_err(|e| e.prefix(format_args!("notebook {}", file.display())))?;
                let body = &raw[BIN_HEADER_LEN..raw.len() - BIN_TRAILER_LEN];
                let validate_section = |section: &[u8], oid_len: usize, base_pos: usize, label: &str| -> Result<(), BoltError> {
                    let row_len = oid_len + 1 + 32;
                    let mut prev: Option<&[u8]> = None;
                    for (idx, chunk) in section.chunks_exact(row_len).enumerate() {
                        let pos = base_pos + idx + 1;
                        let oid_slice = &chunk[..oid_len];
                        if byte_to_kind(chunk[oid_len]).is_none() {
                            return Err(BoltError::own_files(format!(
                                "notebook {}: record {pos}: invalid object kind byte {}",
                                file.display(),
                                chunk[oid_len]
                            )));
                        }
                        if let Some(p) = prev {
                            if oid_slice == p {
                                return Err(BoltError::own_files(format!("notebook {}: record {pos}: duplicate {label} entry", file.display())));
                            }
                            if oid_slice < p {
                                return Err(BoltError::own_files(format!("notebook {}: record {pos}: unsorted {label} section", file.display())));
                            }
                        }
                        prev = Some(oid_slice);
                    }
                    Ok(())
                };
                validate_section(&body[..bytes1], 20, 0, "SHA-1")?;
                validate_section(&body[bytes1..], 32, n1, "SHA-256")?;
                match fmt {
                    ObjectFormat::Sha1 => {
                        for chunk in body[..bytes1].chunks_exact(SHA1_ROW_LEN) {
                            if chunk[20] == commit_byte {
                                let dig: B3Digest = chunk[21..53].try_into().unwrap();
                                if dig >= lo && dig <= hi {
                                    found.push((dig, GitOid::Sha1(chunk[..20].try_into().unwrap())));
                                }
                            }
                        }
                    }
                    ObjectFormat::Sha256 => {
                        for chunk in body[bytes1..].chunks_exact(SHA256_ROW_LEN) {
                            if chunk[32] == commit_byte {
                                let dig: B3Digest = chunk[33..65].try_into().unwrap();
                                if dig >= lo && dig <= hi {
                                    found.push((dig, GitOid::Sha256(chunk[..32].try_into().unwrap())));
                                }
                            }
                        }
                    }
                }
            } else {
                let nb = Self::parse_bytes(&raw).map_err(|e| e.prefix(format_args!("notebook {}", file.display())))?;
                for (&oid, &(kind, dig)) in &nb.entries {
                    if kind == ObjKind::Commit && !nb.legacy_h1_commits.contains(&oid) && oid.format() == fmt && dig >= lo && dig <= hi {
                        found.push((dig, oid));
                    }
                }
            }
        }
        if !Self::is_single_file_path(path) {
            for pair in wal::find_commits_in_wal(path, fmt, lo, hi)? {
                if !found.contains(&pair) {
                    found.push(pair);
                }
            }
        }
        Ok(found)
    }

    /// Load a notebook from disk with no arbitrary size ceiling (validates exact binary length
    /// against record counts before allocating). A non-existent file yields an empty notebook;
    /// any symlink, non-regular file, truncated 0-byte file, or corrupt record returns
    /// `FailureKind::OwnFiles` (exit 3), and one Git ID under two records returns
    /// `FailureKind::TwoRecords` (exit 2).
    pub fn load(path: &Path) -> Result<Self, BoltError> {
        let Some(raw) = read_regular_bytes_opt(path, "notebook").map_err(BoltError::own_files)? else {
            return Ok(Self::default());
        };
        Self::parse_bytes(&raw).map_err(|e| e.prefix(format_args!("notebook {}", path.display())))
    }

    /// Parse pure-binary `GBNB` v2 bytes (or read-only legacy `# git-bolt-notebook-v1` TSV bytes).
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, BoltError> {
        if raw.is_empty() {
            return Err(BoltError::own_files("empty notebook file"));
        }
        if raw.len() >= 4 && &raw[0..4] == BIN_MAGIC {
            return Self::parse_binary(raw);
        }
        if raw.starts_with(b"# git-bolt-notebook-v") {
            let text = std::str::from_utf8(raw).map_err(|_| BoltError::own_files("legacy TSV notebook is not valid UTF-8"))?;
            return Self::parse_legacy_tsv(text);
        }
        Err(BoltError::own_files("invalid notebook header (expected pure-binary GBNB v3 b31)"))
    }

    fn validate_binary_header(raw: &[u8]) -> Result<(usize, usize, usize), BoltError> {
        if raw.len() >= 5 && raw[4] == RETIRED_BIN_VERSION_V2 {
            return Err(BoltError::own_files("retired GBNB v2 Notebook (pre-b31); run `git bolt migrate` to migrate to notebook/b31/"));
        }
        if raw.len() < BIN_HEADER_LEN {
            return Err(BoltError::own_files(format!("truncated binary notebook header ({} bytes)", raw.len())));
        }
        if raw[4] != BIN_VERSION {
            return Err(BoltError::own_files(format!("unsupported binary notebook version {} (expected {BIN_VERSION})", raw[4])));
        }
        if raw[5] != 0 || raw[6] != 0 || raw[7] != 0 {
            return Err(BoltError::own_files("non-zero reserved flags in binary notebook header"));
        }
        if &raw[8..12] != BIN_PROFILE_ID || &raw[12..16] != &[0u8; 4] {
            return Err(BoltError::own_files("unsupported binary notebook profile ID (expected b31)"));
        }
        let n1 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap())).map_err(|_| BoltError::own_files("sha1 count overflow"))?;
        let n256 = usize::try_from(u64::from_le_bytes(raw[24..32].try_into().unwrap())).map_err(|_| BoltError::own_files("sha256 count overflow"))?;
        let bytes1 = n1.checked_mul(SHA1_ROW_LEN).ok_or_else(|| BoltError::own_files("sha1 section size overflow"))?;
        let bytes256 = n256.checked_mul(SHA256_ROW_LEN).ok_or_else(|| BoltError::own_files("sha256 section size overflow"))?;
        let expected_len = BIN_HEADER_LEN
            .checked_add(bytes1)
            .and_then(|v| v.checked_add(bytes256))
            .and_then(|v| v.checked_add(BIN_TRAILER_LEN))
            .ok_or_else(|| BoltError::own_files("notebook size overflow"))?;
        if raw.len() != expected_len {
            return Err(BoltError::own_files(format!("binary notebook length {} does not match header ({expected_len} bytes)", raw.len())));
        }
        let payload_end = raw.len() - BIN_TRAILER_LEN;
        let expected_tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &raw[..payload_end]);
        if raw[payload_end..] != expected_tag {
            return Err(BoltError::own_files("binary notebook BLAKE3 checksum mismatch (corrupted shard)"));
        }
        Ok((n1, n256, bytes1))
    }

    fn parse_binary_section<const N: usize>(&mut self, section: &[u8], base_pos: usize, label: &str, make_oid: fn([u8; N]) -> GitOid) -> Result<(), BoltError> {
        let row_len = N + 1 + 32;
        let mut prev_oid: Option<[u8; N]> = None;
        for (idx, chunk) in section.chunks_exact(row_len).enumerate() {
            let pos = base_pos + idx + 1;
            let oid_bytes: [u8; N] = chunk[..N].try_into().unwrap();
            let raw_kind = chunk[N];
            let kind = byte_to_kind(raw_kind).ok_or_else(|| BoltError::own_files(format!("record {pos}: invalid object kind byte {raw_kind}")))?;
            let b3: B3Digest = chunk[N + 1..row_len].try_into().unwrap();
            let oid = make_oid(oid_bytes);
            if let Some(prev) = prev_oid {
                if oid_bytes == prev {
                    return match self.check_and_record(kind, oid, b3) {
                        Ok(_) => Err(BoltError::own_files(format!("record {pos}: duplicate {label} entry"))),
                        Err(_) => Err(BoltError::two_records(self.two_records(pos, kind, oid, b3))),
                    };
                }
                if oid_bytes < prev {
                    if let Some(&(prev_kind, prev_b3)) = self.entries.get(&oid)
                        && (prev_kind, prev_b3) != (kind, b3)
                    {
                        return Err(BoltError::two_records(self.two_records(pos, kind, oid, b3)));
                    }
                    return Err(BoltError::own_files(format!("record {pos}: unsorted {label} section")));
                }
            }
            prev_oid = Some(oid_bytes);
            self.entries.insert(oid, (kind, b3));
            if raw_kind == LEGACY_COMMIT_KIND_BYTE {
                self.legacy_h1_commits.insert(oid);
            }
        }
        Ok(())
    }

    fn parse_binary(raw: &[u8]) -> Result<Self, BoltError> {
        let (n1, _n256, bytes1) = Self::validate_binary_header(raw)?;
        let mut nb = Self::default();
        let body = &raw[BIN_HEADER_LEN..raw.len() - BIN_TRAILER_LEN];
        nb.parse_binary_section::<20>(&body[..bytes1], 0, "SHA-1", GitOid::Sha1)?;
        nb.parse_binary_section::<32>(&body[bytes1..], n1, "SHA-256", GitOid::Sha256)?;
        Ok(nb)
    }

    /// Read a retired `GBNB` v2 / legacy `.tsv` / `GBWF` v1 (pre-`b31`) Notebook strictly read-only
    /// for `git bolt migrate`. Rejects `GBNB` v3 and `GBWF` v2 files so `b31` and pre-`b31` never mix.
    pub fn load_pre_b31_dir(dir: &Path) -> Result<(Notebook, usize), BoltError> {
        let mut merged = Notebook::default();
        let mut legacy_v2_files = 0usize;
        let mut errs = Vec::new();
        for file in notebook_files(dir).map_err(BoltError::own_files)? {
            let Some(raw) = read_regular_bytes_opt(&file, "legacy notebook").map_err(BoltError::own_files)? else {
                continue;
            };
            let nb = if raw.len() >= 24 && &raw[0..4] == BIN_MAGIC && raw[4] == RETIRED_BIN_VERSION_V2 {
                legacy_v2_files += 1;
                if raw[5] != 0 || raw[6] != 0 || raw[7] != 0 {
                    return Err(BoltError::own_files(format!("legacy notebook {}: non-zero reserved flags", file.display())));
                }
                let n1 = usize::try_from(u64::from_le_bytes(raw[8..16].try_into().unwrap())).map_err(|_| BoltError::own_files("sha1 count overflow"))?;
                let n256 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap())).map_err(|_| BoltError::own_files("sha256 count overflow"))?;
                let bytes1 = n1.checked_mul(SHA1_ROW_LEN).ok_or_else(|| BoltError::own_files("sha1 size overflow"))?;
                let bytes256 = n256.checked_mul(SHA256_ROW_LEN).ok_or_else(|| BoltError::own_files("sha256 size overflow"))?;
                let want =
                    24usize.checked_add(bytes1).and_then(|v| v.checked_add(bytes256)).ok_or_else(|| BoltError::own_files("legacy notebook size overflow"))?;
                if raw.len() != want {
                    return Err(BoltError::own_files(format!("legacy notebook {}: truncated or wrong length", file.display())));
                }
                let mut part = Notebook::default();
                let body = &raw[24..];
                part.parse_binary_section::<20>(&body[..bytes1], 0, "SHA-1", GitOid::Sha1)
                    .map_err(|e| e.prefix(format_args!("legacy notebook {}", file.display())))?;
                part.parse_binary_section::<32>(&body[bytes1..], n1, "SHA-256", GitOid::Sha256)
                    .map_err(|e| e.prefix(format_args!("legacy notebook {}", file.display())))?;
                part
            } else if raw.starts_with(b"# git-bolt-notebook-v") {
                let text = std::str::from_utf8(&raw).map_err(|_| BoltError::own_files(format!("legacy notebook {}: invalid UTF-8", file.display())))?;
                Self::parse_legacy_tsv(text).map_err(|e| e.prefix(format_args!("legacy notebook {}", file.display())))?
            } else {
                return Err(BoltError::own_files(format!(
                    "legacy notebook {}: expected pre-b31 GBNB v2 or legacy TSV (refusing to mix b31 GBNB v3)",
                    file.display()
                )));
            };
            merged.overlay_from(&nb, &mut errs);
        }
        if !Self::is_single_file_path(dir) {
            let wal_path = dir.join(wal::WAL_FILE);
            if let Some(raw) = read_regular_bytes_opt(&wal_path, "legacy notebook WAL").map_err(BoltError::own_files)? {
                if raw.len() >= 5 && &raw[0..4] == wal::WAL_FRAME_MAGIC && raw[4] == wal::RETIRED_WAL_FRAME_VERSION_V1 {
                    legacy_v2_files += 1;
                    let nb = wal::parse_wal_v1(&raw).map_err(|e| e.prefix(format_args!("legacy notebook {}", wal_path.display())))?;
                    merged.overlay_from(&nb, &mut errs);
                } else {
                    return Err(BoltError::own_files(format!(
                        "legacy notebook {}: expected pre-b31 GBWF v1 WAL (refusing to mix b31 GBWF v2)",
                        wal_path.display()
                    )));
                }
            }
        }
        if let Some(first) = errs.into_iter().next() {
            return Err(first);
        }
        Ok((merged, legacy_v2_files))
    }

    fn parse_legacy_tsv(raw: &str) -> Result<Self, BoltError> {
        let mut nb = Self::default();
        let mut lineno = 0usize;
        for line in raw.lines() {
            lineno += 1;
            let trimmed = line.strip_suffix('\r').unwrap_or(line);
            if lineno == 1 {
                if trimmed != LEGACY_TSV_HEADER {
                    return Err(BoltError::own_files(format!("line 1: expected header {LEGACY_TSV_HEADER:?}")));
                }
                continue;
            }
            let Some((kind, oid, b3)) = Self::parse_record(lineno, trimmed).map_err(BoltError::own_files)? else {
                continue;
            };
            nb.check_and_record(kind, oid, b3).map(drop).map_err(|_| BoltError::two_records(nb.two_records(lineno, kind, oid, b3)))?;
            if kind == ObjKind::Commit {
                nb.legacy_h1_commits.insert(oid);
            }
        }
        if lineno == 0 {
            return Err(BoltError::own_files(format!("line 1: expected header {LEGACY_TSV_HEADER:?} (empty notebook file)")));
        }
        Ok(nb)
    }

    fn parse_record(lineno: usize, line: &str) -> Result<Option<(ObjKind, GitOid, B3Digest)>, String> {
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let mut parts = line.split('\t');
        let kind_s = parts.next().ok_or_else(|| format!("line {lineno}: missing object kind"))?;
        let oid_s = parts.next().ok_or_else(|| format!("line {lineno}: missing git oid"))?;
        let b3_s = parts.next().ok_or_else(|| format!("line {lineno}: missing blake3 digest"))?;
        if parts.next().is_some() {
            return Err(format!("line {lineno}: unexpected extra tab-separated column"));
        }
        let kind = match kind_s {
            "blob" => ObjKind::Blob,
            "tree" => ObjKind::Tree,
            "commit" => ObjKind::Commit,
            other => return Err(format!("line {lineno}: unsupported object kind {other:?}")),
        };
        let oid = GitOid::from_hex_auto(oid_s).map_err(|e| format!("line {lineno}: {e}"))?;
        let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("line {lineno}: invalid blake3 digest: {e}"))?;
        Ok(Some((kind, oid, b3)))
    }

    /// Parse legacy `# git-bolt-notebook-v1` TSV text (read-only helper).
    pub fn parse(raw: &str) -> Result<Self, BoltError> {
        Self::parse_legacy_tsv(raw)
    }

    /// Encode this Notebook into canonical pure-binary `GBNB` v2 bytes.
    pub fn encode_binary(&self) -> Result<Vec<u8>, String> {
        let mut sha1_rows: Vec<([u8; 20], u8, B3Digest)> = Vec::new();
        let mut sha256_rows: Vec<([u8; 32], u8, B3Digest)> = Vec::new();
        for (&oid, &(kind, b3)) in &self.entries {
            let kb = if kind == ObjKind::Commit && self.legacy_h1_commits.contains(&oid) {
                LEGACY_COMMIT_KIND_BYTE
            } else {
                kind_to_byte(kind).ok_or_else(|| "notebook does not support tag entries".to_owned())?
            };
            match oid {
                GitOid::Sha1(b) => sha1_rows.push((b, kb, b3)),
                GitOid::Sha256(b) => sha256_rows.push((b, kb, b3)),
            }
        }
        // BTreeMap<GitOid, _> already yields Sha1 and Sha256 sorted by raw bytes, but sort explicitly for invariant clarity.
        sha1_rows.sort_unstable_by_key(|r| r.0);
        sha256_rows.sort_unstable_by_key(|r| r.0);
        let total = BIN_HEADER_LEN + sha1_rows.len() * SHA1_ROW_LEN + sha256_rows.len() * SHA256_ROW_LEN + BIN_TRAILER_LEN;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(BIN_MAGIC);
        out.push(BIN_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(BIN_PROFILE_ID);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&(sha1_rows.len() as u64).to_le_bytes());
        out.extend_from_slice(&(sha256_rows.len() as u64).to_le_bytes());
        for (oid, kb, b3) in sha1_rows {
            out.extend_from_slice(&oid);
            out.push(kb);
            out.extend_from_slice(&b3);
        }
        for (oid, kb, b3) in sha256_rows {
            out.extend_from_slice(&oid);
            out.push(kb);
            out.extend_from_slice(&b3);
        }
        let tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &out);
        out.extend_from_slice(&tag);
        debug_assert_eq!(out.len(), total);
        Ok(out)
    }

    pub fn check_and_record(&mut self, kind: ObjKind, oid: GitOid, observed: B3Digest) -> Result<RecordOutcome, RecordMismatch> {
        match self.entries.get(&oid) {
            Some(&(k, recorded)) if k == kind && recorded == observed => Ok(RecordOutcome::Matched),
            Some(&(recorded_kind, recorded)) => Err(RecordMismatch { recorded_kind, kind, oid, recorded, observed }),
            None => {
                self.entries.insert(oid, (kind, observed));
                Ok(RecordOutcome::Added)
            }
        }
    }

    fn validate_serializable(&self) -> Result<(), String> {
        for &(kind, _) in self.entries.values() {
            if kind == ObjKind::Tag {
                return Err("notebook does not support tag entries".into());
            }
        }
        Ok(())
    }

    fn write_legacy_tsv(&self, path: &Path) -> Result<(), String> {
        self.validate_serializable()?;
        atomic_write_new_file(path, true, |w| {
            writeln!(w, "{LEGACY_TSV_HEADER}").map_err(|e| format!("write notebook: {e}"))?;
            for (&oid, &(kind, b3)) in &self.entries {
                writeln!(w, "{}\t{}\t{}", kind.as_str(), oid.to_hex(), to_hex(&b3)).map_err(|e| format!("write notebook: {e}"))?;
            }
            Ok(())
        })
        .map_err(with_notebook_hint)
    }

    fn write_validated(&self, path: &Path) -> Result<(), String> {
        let encoded = self.encode_binary()?;
        atomic_write_new_file(path, true, |w| w.write_all(&encoded).map_err(|e| format!("write notebook: {e}"))).map_err(with_notebook_hint)
    }

    /// Atomically persist the notebook to `path` in pure-binary `GBNB` v2 (`0600` on Unix), refusing symlinks.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate_serializable()?;
        self.write_validated(path)
    }

    fn merge_iter(&mut self, observed: impl IntoIterator<Item = (ObjKind, GitOid, B3Digest)>) -> Result<(usize, usize), BoltError> {
        self.merge_iter_with_oids(observed).map_err(|f| f.err)
    }

    /// Merge `observed` against `self` (canonical H3 plus any per-entry un-upgraded legacy H1
    /// commit markers) and an optional read-only `legacy_overlay` (`<xx>.tsv` from v1-v4, never
    /// mutated on disk). Stamped v3/v4 commit rows are verified against `legacy_h1` and promoted
    /// cleanly to canonical H3, while un-observed legacy commits keep their legacy marker (or stay
    /// in `.tsv`) so they are never mislabeled as H3. Intra-batch `SeenTwice` disagreements are
    /// always checked before promotion.
    fn merge_iter_with_oids_legacy(
        &mut self,
        observed: impl IntoIterator<Item = (ObjKind, GitOid, B3Digest)>,
        legacy_overlay: Option<&Notebook>,
        legacy_h1: &HashMap<GitOid, B3Digest>,
    ) -> Result<(usize, usize, Vec<(ObjKind, GitOid, B3Digest)>), MergeFailure> {
        let mut found: Vec<BoltError> = Vec::new();
        let mut oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut staged: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
        let mut batch_seen: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
        let mut upgraded: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
        let mut matched = 0usize;
        let mut added_count = 0usize;
        for (kind, oid, dig) in observed {
            // Tags are verified by anchor rules and ignored by Notebook (matching Lean 4 Notebook.lean).
            if kind == ObjKind::Tag {
                continue;
            }
            // 1. Always detect intra-batch SeenTwice first (even during legacy commit upgrades!).
            if let Some(&(prev_kind, prev_dig)) = batch_seen.get(&oid) {
                if prev_kind != kind || prev_dig != dig {
                    oids.insert(oid);
                    found.push(BoltError::seen_twice(format!(
                        "Git ID {}: read as a {} with b3:{} and as a {} with b3:{}",
                        oid.to_hex(),
                        prev_kind.as_str(),
                        to_crockford_32(&prev_dig),
                        kind.as_str(),
                        to_crockford_32(&dig)
                    )));
                } else {
                    matched += 1;
                }
                continue;
            }
            batch_seen.insert(oid, (kind, dig));

            // 2. Compare against `self.entries` (canonical `.nb`, or single-file Notebook).
            if let Some(&(prev_kind, prev_dig)) = self.entries.get(&oid) {
                let is_legacy_commit = prev_kind == ObjKind::Commit && self.legacy_h1_commits.contains(&oid);
                if prev_kind == kind && prev_dig == dig {
                    if is_legacy_commit {
                        upgraded.insert(oid, (kind, dig));
                    }
                    matched += 1;
                } else if is_legacy_commit && kind == ObjKind::Commit && legacy_h1.get(&oid) == Some(&prev_dig) {
                    upgraded.insert(oid, (kind, dig));
                    matched += 1;
                } else {
                    oids.insert(oid);
                    let msg = if is_legacy_commit && prev_kind == kind {
                        format!(
                            "{} {} ({}): the legacy Notebook recorded blake3:{}, these bytes have b3:{}",
                            kind.as_str(),
                            oid.to_hex(),
                            oid.format().as_str(),
                            to_hex(&prev_dig),
                            to_crockford_32(&dig)
                        )
                    } else {
                        RecordMismatch { recorded_kind: prev_kind, kind, oid, recorded: prev_dig, observed: dig }.to_string()
                    };
                    found.push(BoltError::notebook_record(msg));
                }
                continue;
            }

            // 3. Compare against read-only sharded legacy `<xx>.tsv` overlay if present.
            if let Some(&(prev_kind, prev_dig)) = legacy_overlay.and_then(|l| l.entries.get(&oid)) {
                let legacy_matches = prev_kind == kind && (prev_dig == dig || (kind == ObjKind::Commit && legacy_h1.get(&oid) == Some(&prev_dig)));
                if legacy_matches {
                    upgraded.insert(oid, (kind, dig));
                    matched += 1;
                } else {
                    oids.insert(oid);
                    let msg = if prev_kind == kind {
                        format!(
                            "{} {} ({}): the legacy Notebook recorded blake3:{}, these bytes have b3:{}",
                            kind.as_str(),
                            oid.to_hex(),
                            oid.format().as_str(),
                            to_hex(&prev_dig),
                            to_crockford_32(&dig)
                        )
                    } else {
                        RecordMismatch { recorded_kind: prev_kind, kind, oid, recorded: prev_dig, observed: dig }.to_string()
                    };
                    found.push(BoltError::notebook_record(msg));
                }
                continue;
            }

            // 4. Brand-new observation.
            staged.insert(oid, (kind, dig));
            added_count += 1;
        }
        if !found.is_empty() {
            return Err(MergeFailure { err: BoltError::join(found), oids });
        }
        let mut delta = Vec::with_capacity(staged.len() + upgraded.len());
        for (&oid, &(kind, dig)) in &staged {
            delta.push((kind, oid, dig));
        }
        for (&oid, &(kind, dig)) in &upgraded {
            delta.push((kind, oid, dig));
        }
        self.entries.extend(staged);
        for (oid, entry) in upgraded {
            self.legacy_h1_commits.remove(&oid);
            self.entries.insert(oid, entry);
        }
        Ok((added_count, matched, delta))
    }

    fn merge_iter_with_oids(&mut self, observed: impl IntoIterator<Item = (ObjKind, GitOid, B3Digest)>) -> Result<(usize, usize), MergeFailure> {
        self.merge_iter_with_oids_legacy(observed, None, &HashMap::new()).map(|(a, m, _)| (a, m))
    }

    /// Verify every entry in `observed` atomically against `self` (including intra-batch
    /// disagreements and cross-type Git OID reuse); on any disagreement return `Err` without
    /// mutating `self`. Returns `(added, matched)` on success.
    pub fn merge_observations(&mut self, observed: &[(ObjKind, GitOid, B3Digest)]) -> Result<(usize, usize), BoltError> {
        self.merge_iter(observed.iter().copied())
    }

    /// Reload the latest on-disk notebook (single `.tsv` file OR 256-way sharded
    /// `<dir>/<00..ff>.tsv` directory), re-verify every observation in `observed`
    /// (failing atomically BEFORE writing any shard if any disagreement exists), and
    /// persist any newly seen entries atomically if `!read_only`.
    /// When `!read_only`, acquires a single kernel-released advisory lock (per file for flat
    /// `.tsv`, or `<dir>/.notebook.lock` for sharded directories — 1 FD max); when `read_only`
    /// is true, creates no lockfiles so verification works on read-only mounts.
    pub fn merge_and_save_locked(path: &Path, observed: &[(ObjKind, GitOid, B3Digest)], read_only: bool) -> Result<(usize, usize, usize), BoltError> {
        Self::merge_and_save_locked_with_oids(path, observed, read_only).map_err(|f| f.err)
    }

    pub(crate) fn merge_and_save_locked_with_oids(
        path: &Path,
        observed: &[(ObjKind, GitOid, B3Digest)],
        read_only: bool,
    ) -> Result<(usize, usize, usize), MergeFailure> {
        Self::merge_and_save_locked_inner(path, observed, &HashMap::new(), read_only, false)
    }

    fn merge_and_save_locked_inner(
        path: &Path,
        observed: &[(ObjKind, GitOid, B3Digest)],
        legacy_h1: &HashMap<GitOid, B3Digest>,
        read_only: bool,
        count_all_shards: bool,
    ) -> Result<(usize, usize, usize), MergeFailure> {
        let single_file = Self::is_single_file_path(path);
        let _lock = if read_only { None } else { Some(Self::write_lock(path, single_file).map_err(|e| MergeFailure::from_err(e.into_bolt_error()))?) };
        let prepared = Self::prepare_merge_with_oids(path, single_file, observed, legacy_h1, read_only)?;
        let untouched_total = if !single_file && count_all_shards {
            let touched_prefixes: BTreeSet<u8> = observed.iter().filter(|(k, _, _)| *k != ObjKind::Tag).map(|(_, oid, _)| oid.as_bytes()[0]).collect();
            let wal_untouched: BTreeSet<GitOid> = match wal::load_wal_opt(path) {
                Ok(Some(w)) => w.entries.keys().copied().filter(|oid| !touched_prefixes.contains(&oid.as_bytes()[0])).collect(),
                Ok(None) => BTreeSet::new(),
                Err(e) => return Err(MergeFailure::from_err(e)),
            };
            let mut extra = 0usize;
            let mut seen_in_shards = BTreeSet::new();
            let mut shard_errors = Vec::new();
            for file in notebook_files(path).map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))? {
                let stem_byte = file.file_stem().and_then(|s| s.to_str()).filter(|s| s.len() == 2).and_then(|s| u8::from_str_radix(s, 16).ok());
                if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) {
                    continue;
                }
                match Self::load(&file) {
                    Ok(nb) => {
                        for oid in nb.entries.keys() {
                            if wal_untouched.contains(oid) {
                                seen_in_shards.insert(*oid);
                            }
                        }
                        extra += nb.len();
                    }
                    Err(e) => shard_errors.push(e),
                }
            }
            if !shard_errors.is_empty() {
                return Err(MergeFailure::from_err(BoltError::join(shard_errors)));
            }
            extra + wal_untouched.difference(&seen_in_shards).count()
        } else {
            0
        };
        let (added, matched, merged_total) = if read_only {
            prepared.counts
        } else {
            continuity::append(path, single_file, prepared).map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))?
        };
        Ok((added, matched, merged_total + untouched_total))
    }

    fn write_lock(path: &Path, single_file: bool) -> Result<FileLock, LockError> {
        refuse_symlink(path).map_err(LockError::OwnFile)?;
        let target = if single_file { path.to_path_buf() } else { path.join("notebook") };
        FileLock::acquire(&target).map_err(|e| e.map_message(with_notebook_hint))
    }

    fn overlay_wal_into_shard(nb: &mut Notebook, wal_items: &[(ObjKind, GitOid, B3Digest, bool)], errors: &mut Vec<BoltError>, oids: &mut BTreeSet<GitOid>) {
        for &(kind, oid, dig, is_legacy) in wal_items {
            if let Some(&(prev_kind, prev_dig)) = nb.entries.get(&oid) {
                let prev_legacy = prev_kind == ObjKind::Commit && nb.legacy_h1_commits.contains(&oid);
                if prev_kind == kind && prev_dig == dig {
                    if !is_legacy {
                        nb.legacy_h1_commits.remove(&oid);
                    }
                } else if prev_legacy && !is_legacy && kind == ObjKind::Commit {
                    nb.legacy_h1_commits.remove(&oid);
                    nb.entries.insert(oid, (kind, dig));
                } else {
                    oids.insert(oid);
                    errors.push(BoltError::two_records(RecordMismatch { recorded_kind: prev_kind, kind, oid, recorded: prev_dig, observed: dig }.to_string()));
                }
            } else {
                nb.entries.insert(oid, (kind, dig));
                if is_legacy && kind == ObjKind::Commit {
                    nb.legacy_h1_commits.insert(oid);
                }
            }
        }
    }

    fn prepare_merge_with_oids(
        path: &Path,
        single_file: bool,
        observed: &[(ObjKind, GitOid, B3Digest)],
        legacy_h1: &HashMap<GitOid, B3Digest>,
        read_only: bool,
    ) -> Result<PreparedMerge, MergeFailure> {
        if single_file {
            let mut nb = Self::load(path).map_err(MergeFailure::from_err)?;
            let before = nb.len();
            let (added, matched, delta) = nb.merge_iter_with_oids_legacy(observed.iter().copied(), None, legacy_h1)?;
            let persisted = if read_only { before } else { nb.len() };
            let write = if !read_only && !delta.is_empty() {
                nb.validate_serializable().map_err(|e| MergeFailure::from_err(BoltError::policy(e)))?;
                PreparedWrite::SingleFile(path.to_path_buf(), nb)
            } else {
                PreparedWrite::None
            };
            return Ok(PreparedMerge { counts: (added, matched, persisted), write });
        }

        refuse_symlink(path).map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))?;
        let wal_opt = wal::load_wal_opt(path).map_err(MergeFailure::from_err)?;
        let wal_len = wal_opt.as_ref().map_or(0, Notebook::len);
        let mut wal_by_shard: BTreeMap<u8, Vec<(ObjKind, GitOid, B3Digest, bool)>> = BTreeMap::new();
        if let Some(ref w) = wal_opt {
            for (&oid, &(kind, dig)) in &w.entries {
                wal_by_shard.entry(oid.as_bytes()[0]).or_default().push((kind, oid, dig, w.legacy_h1_commits.contains(&oid)));
            }
        }

        let mut by_shard: BTreeMap<u8, Vec<(ObjKind, GitOid, B3Digest)>> = BTreeMap::new();
        for &(kind, oid, dig) in observed {
            by_shard.entry(oid.as_bytes()[0]).or_default().push((kind, oid, dig));
        }

        let mut loaded_shards: BTreeMap<u8, (PathBuf, Notebook, bool)> = BTreeMap::new();
        let mut delta_entries: Vec<(ObjKind, GitOid, B3Digest)> = Vec::new();
        let (mut total_added, mut total_matched, mut total_persisted) = (0usize, 0usize, 0usize);
        let mut all_errors: Vec<BoltError> = Vec::new();
        let mut all_oids: BTreeSet<GitOid> = BTreeSet::new();

        let path_absent = |p: &Path| matches!(fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound);

        for (b, items) in by_shard {
            let target_path = path.join(format!("{b:02x}.nb"));
            let mut nb = match Self::load(&target_path) {
                Ok(n) => n,
                Err(e) => {
                    all_errors.push(e);
                    continue;
                }
            };
            // Overlay pending WAL records for this shard BEFORE merging new observations so
            // conflicts against WAL entries fail closed identically to `.nb` shards.
            let has_wal_for_shard = if let Some(w_items) = wal_by_shard.get(&b) {
                Self::overlay_wal_into_shard(&mut nb, w_items, &mut all_errors, &mut all_oids);
                true
            } else {
                false
            };
            // Permanent read-only legacy `<xx>.tsv` overlay: verify any OID absent from `<xx>.nb`/WAL
            // against `<xx>.tsv` without ever mutating `<xx>.tsv`. Fail closed on corrupt `<xx>.tsv`!
            let legacy_path = target_path.with_extension("tsv");
            let legacy_overlay = if !path_absent(&legacy_path) {
                match Self::load(&legacy_path) {
                    Ok(l) => Some(l),
                    Err(e) => {
                        all_errors.push(e);
                        continue;
                    }
                }
            } else {
                None
            };
            let before = nb.len();
            match nb.merge_iter_with_oids_legacy(items, legacy_overlay.as_ref(), legacy_h1) {
                Ok((added, matched, shard_delta)) => {
                    total_added += added;
                    total_matched += matched;
                    total_persisted += if read_only { before } else { nb.len() };
                    let changed = !shard_delta.is_empty();
                    delta_entries.extend(shard_delta);
                    if !read_only && (changed || has_wal_for_shard) && all_errors.is_empty() {
                        match nb.validate_serializable() {
                            Ok(()) => {
                                loaded_shards.insert(b, (target_path, nb, changed || has_wal_for_shard));
                            }
                            Err(e) => all_errors.push(BoltError::policy(e)),
                        }
                    }
                }
                Err(fail) => {
                    all_errors.push(fail.err);
                    all_oids.extend(fail.oids);
                }
            }
        }
        if !all_errors.is_empty() {
            return Err(MergeFailure { err: BoltError::join(all_errors), oids: all_oids });
        }

        let write = if read_only || delta_entries.is_empty() {
            PreparedWrite::None
        } else if wal_len.saturating_add(delta_entries.len()) < wal::WAL_COMPACT_RECORDS {
            // Fast path: 1 sequential append + 1 fdatasync (`sync_data()`) to `wal.nb`.
            PreparedWrite::AppendWal { wal_path: path.join(wal::WAL_FILE), entries: delta_entries }
        } else {
            // Checkpoint path: WAL reached `WAL_COMPACT_RECORDS` or this is a bulk scan.
            // Merge any remaining WAL shards not touched by `observed`, validate all dirty shards,
            // and durably persist `.nb` shards BEFORE removing `wal.nb`.
            for (b, w_items) in &wal_by_shard {
                if loaded_shards.contains_key(b) {
                    continue;
                }
                let target_path = path.join(format!("{b:02x}.nb"));
                let mut nb = match Self::load(&target_path) {
                    Ok(n) => n,
                    Err(e) => {
                        all_errors.push(e);
                        continue;
                    }
                };
                Self::overlay_wal_into_shard(&mut nb, w_items, &mut all_errors, &mut all_oids);
                if all_errors.is_empty() {
                    match nb.validate_serializable() {
                        Ok(()) => {
                            loaded_shards.insert(*b, (target_path, nb, true));
                        }
                        Err(e) => all_errors.push(BoltError::policy(e)),
                    }
                }
            }
            if !all_errors.is_empty() {
                return Err(MergeFailure { err: BoltError::join(all_errors), oids: all_oids });
            }
            let shards = loaded_shards.into_values().filter(|(_, _, dirty)| *dirty).map(|(p, nb, _)| (p, nb)).collect();
            PreparedWrite::CheckpointShards { dir: path.to_path_buf(), shards, remove_wal: wal_opt.is_some() }
        };
        Ok(PreparedMerge { counts: (total_added, total_matched, total_persisted), write })
    }
}

pub(crate) struct MergeFailure {
    pub(crate) err: BoltError,
    pub(crate) oids: BTreeSet<GitOid>,
}

impl MergeFailure {
    pub(crate) fn from_err(err: BoltError) -> Self {
        Self { err, oids: BTreeSet::new() }
    }

    fn with_oid_if_stated(err: BoltError, oid: GitOid) -> Self {
        let mut oids = BTreeSet::new();
        if err.kind() == FailureKind::StatedDigest {
            oids.insert(oid);
        }
        Self { err, oids }
    }
}

pub fn parse_fetch_head_oids(raw: &[u8], fmt: crate::git::ObjectFormat) -> Vec<GitOid> {
    let want_len = fmt.hex_len();
    raw.split(|&b| b == b'\n')
        .filter_map(|line| {
            let tok = line.split(|&b| b == b'\t' || b == b' ' || b == b'\r').next()?;
            (tok.len() == want_len).then(|| std::str::from_utf8(tok).ok().and_then(|s| GitOid::from_hex(s, fmt).ok()))?
        })
        .collect()
}

fn read_fetch_head_oids(repo: &GitRepo) -> Result<Vec<GitOid>, String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    let Some(raw) = read_regular_bytes_opt(&fh, "FETCH_HEAD")? else {
        return Ok(Vec::new());
    };
    Ok(parse_fetch_head_oids(&raw, repo.object_format))
}

fn collect_repo_digests_in_session(
    repo: &mut GitRepo,
    allow_shallow: bool,
    mut session: VerifySession,
) -> Result<(ScanReport, Vec<(ObjKind, GitOid, B3Digest)>, HashMap<GitOid, B3Digest>), MergeFailure> {
    let mut refs = repo.refs_with_detached_head(allow_shallow).map_err(|e| MergeFailure::from_err(BoltError::policy(e)))?;
    for oid in read_fetch_head_oids(repo).map_err(|e| MergeFailure::from_err(BoltError::policy(e)))? {
        match repo.object_info_oid(&oid) {
            Ok(_) => refs.push(("FETCH_HEAD".to_owned(), oid)),
            Err(e) if e.kind == StoreErrorKind::Missing => continue,
            Err(e) => return Err(MergeFailure::from_err(BoltError::policy(format!("inspect FETCH_HEAD object {}: {}", oid.to_hex(), e.message)))),
        }
    }

    let ctx = ContextKeys::new();
    let mut refs_checked = 0usize;

    for (refname, oid) in &refs {
        let safe_ref = sanitize_for_tty(refname);
        let (target_kind, target_oid, tree_pin, pin) =
            peel_ref_with_anchors(repo, refname, oid, refname != "FETCH_HEAD").map_err(|e| MergeFailure::with_oid_if_stated(e, *oid))?;
        match target_kind {
            ObjKind::Commit => {
                if let Some(exp_tree) = tree_pin {
                    let actual_tree = session
                        .anchored_tree_for(repo, &ctx, &target_oid, exp_tree)
                        .map_err(|e| MergeFailure::with_oid_if_stated(BoltError::from(e).prefix(format_args!("scan ref {safe_ref}")), target_oid))?;
                    if actual_tree != *exp_tree.as_bytes() {
                        let got_disp = exp_tree.profile().format_digest(&actual_tree);
                        return Err(MergeFailure::with_oid_if_stated(
                            BoltError::stated_digest(format!("scan ref {safe_ref}: Bolt-Tree states {}, the tree hashes to {got_disp}", exp_tree.display())),
                            target_oid,
                        ));
                    }
                }
                let _ = verify_ref_commit_in_session(repo, &ctx, &safe_ref, &target_oid, pin, true, &mut session)
                    .map_err(|e| MergeFailure::with_oid_if_stated(e, target_oid))?;
            }
            ObjKind::Tree | ObjKind::Blob => {
                if pin.is_some() || tree_pin.is_some() {
                    return Err(MergeFailure::from_err(BoltError::policy(format!(
                        "ref {safe_ref}: pins a BLAKE3 commit digest but points to a {}",
                        target_kind.as_str()
                    ))));
                }
                session
                    .standalone(repo, &ctx, target_kind, &target_oid)
                    .map_err(|e| MergeFailure::with_oid_if_stated(e.prefix(format_args!("scan {} ref {safe_ref}", target_kind.as_str())), target_oid))?;
            }
            ObjKind::Tag => {
                return Err(MergeFailure::from_err(BoltError::policy(format!("scan ref {safe_ref}: unresolved tag object {}", target_oid.to_hex()))));
            }
        }
        refs_checked += 1;
    }

    let cache = session.into_cache();
    let legacy_h1 = cache.computed_legacy_h1_commits();
    let mut dedup = Notebook::default();
    dedup.merge_iter_with_oids(cache.iter_computed_digests())?;
    let count_kind = |k| dedup.entries.values().filter(|&&(ek, _)| ek == k).count();
    let report = ScanReport {
        refs_checked,
        commits_checked: count_kind(ObjKind::Commit),
        trees_checked: count_kind(ObjKind::Tree),
        blobs_checked: count_kind(ObjKind::Blob),
        added: 0,
        matched: 0,
        total_entries: 0,
    };
    let observed = dedup.entries.into_iter().map(|(o, (k, d))| (k, o, d)).collect();
    Ok((report, observed, legacy_h1))
}

/// Scan every reachable commit, tree, and blob in `repo` (including `FETCH_HEAD` and
/// non-commit blob/tree refs; 100% read-only toward Git) and verify every computed
/// canonical BLAKE3 digest against `notebook`.
///
/// On any disagreement, returns `Err` listing all disagreeing objects and leaves
/// `notebook` untouched (no conflicting or partial entries are added).
pub fn scan_repo(repo: &mut GitRepo, notebook: &mut Notebook, allow_shallow: bool) -> Result<ScanReport, BoltError> {
    let (report, observed, legacy_h1) = collect_repo_digests_in_session(repo, allow_shallow, VerifySession::new(allow_shallow)).map_err(|f| f.err)?;
    let (added, matched, _) = notebook.merge_iter_with_oids_legacy(observed, None, &legacy_h1).map_err(|f| f.err)?;
    Ok(ScanReport { added, matched, total_entries: notebook.len(), ..report })
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`,
/// reusing an existing memory-only `VerifySession` (e.g. after verifying anchored tags).
pub fn scan_repo_to_path_in_session(
    repo: &mut GitRepo,
    notebook_path: &Path,
    allow_shallow: bool,
    read_only: bool,
    session: VerifySession,
) -> Result<ScanReport, BoltError> {
    evidence::check_watched_in_repo(repo, notebook_path, read_only)?;
    let capture = |repo: &mut GitRepo, f: MergeFailure| {
        let oids: Vec<GitOid> = f.oids.into_iter().collect();
        evidence::capture_disagreeing_objects(repo, notebook_path, f.err, &oids, read_only)
    };
    let (report, observed, legacy_h1) = match collect_repo_digests_in_session(repo, allow_shallow, session) {
        Ok(ok) => ok,
        Err(mut f) => {
            if f.err.kind() == FailureKind::StatedDigest {
                let extra: Vec<GitOid> = f.oids.iter().copied().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
                f.oids.extend(extra);
            }
            return Err(capture(repo, f));
        }
    };
    let (added, matched, total_entries) = match Notebook::merge_and_save_locked_inner(notebook_path, &observed, &legacy_h1, read_only, true) {
        Ok(ok) => ok,
        Err(f) => return Err(capture(repo, f)),
    };
    Ok(ScanReport { added, matched, total_entries, ..report })
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`.
/// Reloads the latest on-disk notebook under an exclusive lock before saving so
/// concurrent `git bolt watch` / `fetch` / `scan` processes never lose updates
/// or miss a disagreement race.
pub fn scan_repo_to_path(repo: &mut GitRepo, notebook_path: &Path, allow_shallow: bool, read_only: bool) -> Result<ScanReport, BoltError> {
    scan_repo_to_path_in_session(repo, notebook_path, allow_shallow, read_only, VerifySession::new(allow_shallow))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::to_hex;

    #[test]
    fn binary_gbnb_v2_conflict_salvage_drops_conflicting_id_and_never_guesses_winner() {
        let o1 = GitOid::Sha1([0x11; 20]);
        let o2 = GitOid::Sha1([0x22; 20]);
        let mut raw = Vec::new();
        raw.extend_from_slice(BIN_MAGIC);
        raw.push(BIN_VERSION);
        raw.extend_from_slice(&[0u8; 3]);
        raw.extend_from_slice(BIN_PROFILE_ID);
        raw.extend_from_slice(&[0u8; 4]);
        raw.extend_from_slice(&3u64.to_le_bytes()); // 3 SHA-1 rows (two conflicting for o1 + one clean o2)
        raw.extend_from_slice(&0u64.to_le_bytes());
        for (oid, dig) in [(o1, [0xaa; 32]), (o1, [0xbb; 32]), (o2, [0xcc; 32])] {
            raw.extend_from_slice(oid.as_bytes());
            raw.push(kind_to_byte(ObjKind::Commit).unwrap());
            raw.extend_from_slice(&dig);
        }
        assert!(Notebook::parse_bytes(&raw).is_err(), "conflicting binary shard must fail load");
        let s = Notebook::salvage(&raw);
        assert_eq!(s.kept.len(), 1, "conflicting o1 must NOT remain in kept");
        assert!(s.kept.get(ObjKind::Commit, &o1).is_none(), "conflicting o1 must never stay in kept");
        assert_eq!(s.kept.get(ObjKind::Commit, &o2), Some([0xcc; 32]));
        assert_eq!(s.conflicts.len(), 1);
    }

    #[test]
    fn binary_gbnb_v2_roundtrip_mixed_sha1_sha256_and_corruption_checks() {
        let mut nb = Notebook::default();
        let o1 = GitOid::Sha1([0x11; 20]);
        let o2 = GitOid::Sha256([0x22; 32]);
        let d1 = [0xaa; 32];
        let d2 = [0xbb; 32];
        nb.check_and_record(ObjKind::Commit, o1, d1).unwrap();
        nb.check_and_record(ObjKind::Tree, o2, d2).unwrap();

        let bytes = nb.encode_binary().unwrap();
        assert_eq!(&bytes[0..4], b"GBNB");
        assert_eq!(bytes[4], 3);
        assert_eq!(&bytes[8..12], b"b31\0");
        assert_eq!(bytes.len(), BIN_HEADER_LEN + SHA1_ROW_LEN + SHA256_ROW_LEN + BIN_TRAILER_LEN);
        assert_eq!(Notebook::parse_bytes(&bytes).unwrap(), nb);

        // Single bit flip in digest payload MUST fail closed with OwnFiles (exit 3), never silent corruption!
        let mut bitflip = bytes.clone();
        bitflip[BIN_HEADER_LEN + 25] ^= 0x01;
        assert_eq!(Notebook::parse_bytes(&bitflip).unwrap_err().kind(), FailureKind::OwnFiles);

        // Truncated, future-version, wrong-flag, and wrong-length binary files fail closed.
        assert!(Notebook::parse_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut future = bytes.clone();
        future[4] = 4;
        assert!(Notebook::parse_bytes(&future).is_err());
        let mut bad_flag = bytes.clone();
        bad_flag[5] = 1;
        assert!(Notebook::parse_bytes(&bad_flag).is_err());

        // Truncated binary shard salvages intact leading records cleanly!
        let salvaged = Notebook::salvage(&bytes[..BIN_HEADER_LEN + SHA1_ROW_LEN + 10]);
        assert_eq!(salvaged.kept.len(), 1);
        assert_eq!(salvaged.dropped, 1);
        assert_eq!(salvaged.kept.get(ObjKind::Commit, &o1), Some(d1));
    }

    #[test]
    fn salvage_keeps_what_parses_and_refuses_a_conflicting_pair() {
        let (one, two) = ("1".repeat(40), "2".repeat(40));
        let (a_dig, b_dig) = ([0xaa; 32], [0xbb; 32]);
        let (a, b) = (to_hex(&a_dig), to_hex(&b_dig));
        let (a_b3, b_b3) = (to_crockford_32(&a_dig), to_crockford_32(&b_dig));
        let found = |raw: &[u8]| {
            let s = Notebook::salvage(raw);
            if let Some(c) = s.first_conflict { Err(c) } else { Ok((s.kept.len(), s.dropped, s.cause)) }
        };
        let whole = format!("{LEGACY_TSV_HEADER}\ncommit\t{one}\t{a}\nblob\t{two}\t{b}\n");
        assert_eq!(found(whole.as_bytes()), Ok((2, 0, String::new())), "a sound file loses nothing");
        assert_eq!(found(b""), Ok((0, 0, "an empty file".into())));
        assert_eq!(found(&whole.as_bytes()[..whole.len() - 20]), Ok((1, 1, "its last line cut short".into())));
        assert_eq!(found(&whole.as_bytes()[..whole.len() - 1]), Ok((2, 0, String::new())));
        let headless = &whole[LEGACY_TSV_HEADER.len() + 1..];
        assert_eq!(found(headless.as_bytes()), Ok((2, 0, "no header line".into())));
        let mut garbled = format!("{LEGACY_TSV_HEADER}\ncommit\t{one}\t{a}\nnot a record\n").into_bytes();
        garbled.extend_from_slice(b"\xff\xfe\n");
        garbled.extend_from_slice(format!("blob\t{two}\t{b}\n").as_bytes());
        assert_eq!(found(&garbled), Ok((2, 2, "lines that are no record".into())));
        for (second, named) in [
            (format!("commit\t{one}\t{b}"), format!("commit {one} b3:{a_b3} and commit {one} b3:{b_b3}")),
            (format!("blob\t{one}\t{a}"), format!("commit {one} b3:{a_b3} and blob {one} b3:{a_b3}")),
        ] {
            let err = found(format!("{LEGACY_TSV_HEADER}\ncommit\t{one}\t{a}\nnot a record\n{second}\n").as_bytes()).unwrap_err();
            assert_eq!(err, format!("record 4: one Git ID under two records: {named}"));
        }
    }

    #[test]
    fn a_backup_alone_leaves_the_damaged_file_refused_and_no_backup_is_overwritten() {
        let dir = env::temp_dir().join(format!("git-bolt-repair-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("04.nb");
        let damaged = format!("{LEGACY_TSV_HEADER}\ncommit\t{}\t{}", "1".repeat(40), "a".repeat(45));
        fs::write(&file, &damaged).unwrap();
        let first = backup_unchanged(&file, damaged.as_bytes()).unwrap().0;
        assert_eq!(first, dir.join("04.nb.damaged-1"));
        assert_eq!(fs::read(&first).unwrap(), damaged.as_bytes());
        assert_eq!(fs::read(&file).unwrap(), damaged.as_bytes(), "the damaged file is as it was");
        assert!(Notebook::load(&file).is_err(), "and still refused");
        let done = Notebook::repair_at(&dir, RepairMode::Strict).unwrap();
        let second = dir.join("04.nb.damaged-2");
        assert_eq!(done, [(file.clone(), Repair::Repaired { kept: 0, dropped: 1, cause: "its last line cut short".into(), backup: second.clone() })]);
        assert_eq!(fs::read(&first).unwrap(), damaged.as_bytes());
        assert_eq!(fs::read(&second).unwrap(), damaged.as_bytes());
        assert_eq!(Notebook::load(&file).unwrap().len(), 0);
        assert!(Notebook::repair_at(&dir, RepairMode::Strict).unwrap().is_empty(), "a Notebook that loads is not touched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn salvage_setting_aside_drops_all_conflicting_records_and_fails_closed_when_evidence_unwritable() {
        let (one, two, three) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
        let (a_d, b_d, c_d) = ([0xaa; 32], [0xbb; 32], [0xcc; 32]);
        let (a, b, c) = (to_hex(&a_d), to_hex(&b_d), to_hex(&c_d));
        let (a_b3, b_b3, c_b3) = (to_crockford_32(&a_d), to_crockford_32(&b_d), to_crockford_32(&c_d));
        let raw = format!(
            "{LEGACY_TSV_HEADER}\ncommit\t{one}\t{a}\nblob\t{two}\t{b}\nblob\t{two}\t{b}\ncommit\t{one}\t{b}\nblob\t{one}\t{c}\nnot a record\nblob\t{three}\t{c}\n"
        );
        let s = Notebook::salvage(raw.as_bytes());
        assert_eq!(s.kept.len(), 2, "only non-conflicting IDs two and three stay kept");
        assert_eq!(s.dropped, 1);
        assert!(s.cause.contains("conflicting records for one Git ID"), "{}", s.cause);
        let oid_one = GitOid::from_hex(&one, crate::git::ObjectFormat::Sha1).unwrap();
        assert!(!s.kept.entries.contains_key(&oid_one), "conflicting ID must never stay in kept");
        assert_eq!(s.conflicts[&oid_one].len(), 3, "all three distinct records captured");

        let dir = env::temp_dir().join(format!("git-bolt-setaside-failclosed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shard = dir.join("11.nb");
        fs::write(&shard, &raw).unwrap();
        fs::write(dir.join("evidence"), b"blocking file").unwrap();
        let done = Notebook::repair_at(&dir, RepairMode::SetAsideConflicts).unwrap();
        assert_eq!(done.len(), 1);
        assert!(matches!(&done[0].1, Repair::Refused(msg) if msg.contains("not a directory")), "{done:?}");
        assert_eq!(fs::read_to_string(&shard).unwrap(), raw, "shard must remain unchanged when evidence save fails");
        let _ = fs::remove_dir_all(&dir);

        let dir2 = env::temp_dir().join(format!("git-bolt-setaside-multi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).unwrap();
        let four = "4".repeat(40);
        let oid_four = GitOid::from_hex(&four, crate::git::ObjectFormat::Sha1).unwrap();
        let multi =
            format!("{LEGACY_TSV_HEADER}\ncommit\t{one}\t{a}\ncommit\t{one}\t{b}\nblob\t{one}\t{c}\nblob\t{four}\t{a}\nblob\t{four}\t{b}\nblob\t{two}\t{b}\n");
        let shard2 = dir2.join("11.nb");
        fs::write(&shard2, &multi).unwrap();

        let ev2 = crate::evidence::evidence_dir_for_notebook(&dir2);
        let multi_s = Notebook::salvage(multi.as_bytes());
        assert!(multi_s.cause.contains("multiple Git IDs"), "{}", multi_s.cause);
        let snap = crate::evidence::save_notebook_snapshot(&ev2, "11.nb", multi.as_bytes()).unwrap().into_inner();
        let snap_lbl = snap.file_name().unwrap().to_str().unwrap();
        let four_notes = format_conflict_watch_notes("11.nb", snap_lbl, oid_four, &multi_s.conflicts[&oid_four]);
        let bad_note = crate::evidence::save_watch_note(&ev2, oid_four, &four_notes[0]).unwrap().into_inner();
        fs::write(&bad_note, b"corrupted partial watch note").unwrap();

        let first_try = Notebook::repair_at(&dir2, RepairMode::SetAsideConflicts).unwrap();
        assert!(matches!(&first_try[0].1, Repair::Refused(m) if m.contains("does not match expected digest")), "{first_try:?}");
        assert_eq!(fs::read_to_string(&shard2).unwrap(), multi, "partial evidence failure must leave active shard untouched");

        fs::remove_file(&bad_note).unwrap();
        let retry = Notebook::repair_at(&dir2, RepairMode::SetAsideConflicts).unwrap();
        assert!(matches!(&retry[0].1, Repair::ConflictsSetAside { kept: 1, dropped: 0, set_aside: 2, .. }), "{retry:?}");
        let watch_txt: String = fs::read_dir(&ev2)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.contains("-watch-")))
            .map(|p| fs::read_to_string(p).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            format!("commit {one} b3:{a_b3}"),
            format!("commit {one} b3:{b_b3}"),
            format!("blob {one} b3:{c_b3}"),
            format!("blob {four} b3:{a_b3}"),
            format!("blob {four} b3:{b_b3}"),
        ] {
            assert!(watch_txt.contains(&needle), "missing {needle} in persisted watch notes:\n{watch_txt}");
        }

        let mut huge_pairs = BTreeSet::new();
        for i in 0..750u16 {
            let mut b3 = [0u8; 32];
            b3[0..2].copy_from_slice(&i.to_be_bytes());
            huge_pairs.insert((ObjKind::Blob, b3));
        }
        let chunks = format_conflict_watch_notes("11.nb", "snap", oid_one, &huge_pairs);
        assert!(chunks.len() >= 2, "expected multiple chunks, got {}", chunks.len());
        for ch in &chunks {
            assert!(ch.len() as u64 <= crate::evidence::MAX_WATCH_NOTE_BYTES);
            crate::evidence::save_watch_note(&ev2, oid_one, ch).unwrap();
        }
        assert_eq!(chunks.iter().flat_map(|c| c.lines().filter(|l| l.starts_with("record: "))).count(), 750);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_merge_tells_the_notebooks_record_from_a_second_read_in_one_run() {
        use crate::error::FailureKind;
        let (one, two) = (GitOid::Sha1([1; 20]), GitOid::Sha1([2; 20]));
        let mut nb = Notebook::default();
        nb.merge_iter([(ObjKind::Commit, one, [0xaa; 32])]).unwrap();
        let recorded = nb.merge_iter([(ObjKind::Commit, one, [0xbb; 32])]).unwrap_err();
        assert_eq!(recorded.kind(), FailureKind::NotebookRecord);
        assert!(recorded.message().contains(&format!("the Notebook recorded b3:{}", to_crockford_32(&[0xaa; 32]))), "{recorded}");
        let kind = nb.merge_iter([(ObjKind::Blob, one, [0xaa; 32])]).unwrap_err();
        assert_eq!(
            (kind.kind(), kind.message().contains("the Notebook recorded a commit, these bytes are a blob")),
            (FailureKind::NotebookRecord, true),
            "{kind}"
        );
        for second in [(ObjKind::Tree, two, [0xdd; 32]), (ObjKind::Blob, two, [0xcc; 32])] {
            let twice = nb.merge_iter([(ObjKind::Tree, two, [0xcc; 32]), second]).unwrap_err();
            assert_eq!(twice.kind(), FailureKind::SeenTwice, "{twice}");
            assert!(
                twice.message().starts_with(&format!("Git ID {}: read as a tree with b3:{}", two.to_hex(), to_crockford_32(&[0xcc; 32])))
                    && !twice.message().contains("Notebook"),
                "{twice}"
            );
        }
        let both = nb.merge_iter([(ObjKind::Commit, one, [0xbb; 32]), (ObjKind::Tree, two, [0xcc; 32]), (ObjKind::Tree, two, [0xdd; 32])]).unwrap_err();
        assert_eq!(both.kind(), FailureKind::SeenTwice);
        assert!(both.message().contains("\nalso, YOUR NOTEBOOK AND THESE BYTES DISAGREE: commit "), "{both}");
        assert_eq!(nb.len(), 1, "a refused batch records nothing");
    }

    #[test]
    fn parse_rejects_malformed_and_conflicting_lines() {
        assert!(Notebook::parse("bad header\n").is_err());
        let sha1 = "1".repeat(40);
        let b1 = "a".repeat(64);
        let b2 = "b".repeat(64);
        let valid = format!("{LEGACY_TSV_HEADER}\ncommit\t{sha1}\t{b1}\n");
        let nb = Notebook::parse(&valid).expect("valid notebook");
        assert_eq!(nb.len(), 1);

        let conflict = format!("{LEGACY_TSV_HEADER}\ncommit\t{sha1}\t{b1}\ncommit\t{sha1}\t{b2}\n");
        let err = Notebook::parse(&conflict).unwrap_err();
        assert_eq!(err.kind(), FailureKind::TwoRecords);
        assert!(err.message().contains("record 3: one Git ID under two records: commit "), "err={err}");

        let bad_kind = format!("{LEGACY_TSV_HEADER}\ntag\t{sha1}\t{b1}\n");
        assert_eq!(Notebook::parse(&bad_kind).unwrap_err().kind(), FailureKind::OwnFiles);

        let bad_len = format!("{LEGACY_TSV_HEADER}\nblob\tabcd\t{b1}\n");
        assert_eq!(Notebook::parse(&bad_len).unwrap_err().kind(), FailureKind::OwnFiles);
    }

    #[test]
    fn merge_and_save_locked_catches_conflicting_concurrent_observations() {
        let dir = env::temp_dir().join(format!("git-bolt-nb-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nb = dir.join("notebook.nb");
        let oid = GitOid::Sha1([0x42; 20]);
        Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
        let err = Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xbb; 32])], false).unwrap_err();
        assert_eq!(err.kind(), FailureKind::NotebookRecord);
        assert!(err.message().contains("the Notebook recorded b3:") && err.message().contains(", these bytes have b3:"), "err={err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let existing = dir.join("shared-existing");
            fs::create_dir_all(&existing).unwrap();
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
            let nb2 = existing.join("nb.nb");
            Notebook::merge_and_save_locked(&nb2, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
            let mode = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "ensure_private_dir must not chmod an already-existing parent dir");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
