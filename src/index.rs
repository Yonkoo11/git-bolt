//! Compact, unobtrusive, deterministic `BLAKE3 (b31) -> native Git OID` commit lookup index
//! (`refs/bolt/index`, v3). See `SPEC.md §6.4` for the normative wire and tree format.

use crate::base32::{B3_CROCKFORD_LEN, decode_crockford_prefix, to_crockford_32};
use crate::cache::Scope;
use crate::canonical::{B31_PROFILE_BYTE, B31Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session_oid};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{atomic_write_new_file, read_bounded_regular_bytes_opt};
use crate::git::{GitOid, GitRepo, ObjectFormat, TempDirGuard, scrubbed_git_cmd};
use crate::hooks::inspect_revision_links;
use crate::notebook::Notebook;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, Command, Stdio};

/// Dedicated hidden Git ref storing the 256-way sharded commit lookup index.
pub const INDEX_REF: &str = "refs/bolt/index";

const SHARD_MAGIC: &[u8; 4] = b"GBIX";
const SHARD_VERSION: u8 = 3;
const RETIRED_V2_VERSION: u8 = 2;
const HEADER_LEN: usize = 8;
const MAX_TREE_LIST_BYTES: usize = 256 * 1024;
const MAX_SHARD_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 8192;
const MAX_AMBIGUOUS_REPORTED: usize = 8;
const MIN_PREFIX_CROCKFORD: usize = 8;
const CHECKPOINT_HEADER: &str = "# git-bolt-index-checkpoint-v4";
const NULL_GIT_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// True strictly for the hidden `refs/bolt/index` ref (never matching any branch, tag,
/// or remote-tracking branch under `refs/remotes/*`).
pub fn is_index_ref(refname: &str) -> bool {
    refname == INDEX_REF
}

/// One decoded v2 commit-index shard record (H3-only: `digest[1..32] || oid`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexRow {
    pub digest: [u8; 32],
    pub oid: GitOid,
}

/// Parsed, validated `b3` commit lookup query (`<8..=52-crockford>`, optional `b3:` prefix).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexQuery {
    prefix: String,
    lo: [u8; 32],
    hi: [u8; 32],
}

impl IndexQuery {
    pub fn parse(raw: &str) -> Result<Self, BoltError> {
        let stripped = raw.strip_prefix("b3:").unwrap_or(raw);
        let (lo, hi) = decode_crockford_prefix(stripped, MIN_PREFIX_CROCKFORD).map_err(|e| {
            BoltError::policy(format!(
                "invalid b3 index query {:?}: expected {MIN_PREFIX_CROCKFORD}..={B3_CROCKFORD_LEN} lowercase Crockford Base32 chars (optional `b3:` prefix): {e}",
                sanitize_for_tty(raw)
            ))
        })?;
        Ok(Self { prefix: stripped.to_owned(), lo, hi })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn shard_byte(&self) -> u8 {
        self.lo[0]
    }

    pub fn shard_name(&self) -> String {
        format!("{:02x}", self.lo[0])
    }

    pub fn is_exact(&self) -> bool {
        self.prefix.len() == B3_CROCKFORD_LEN
    }

    pub fn display_id(&self) -> String {
        format!("b3:{}", self.prefix)
    }

    pub fn exact_digest(&self) -> Option<[u8; 32]> {
        self.is_exact().then_some(self.lo)
    }
}

/// Result of searching a single validated commit-index shard blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShardLookup {
    NotFound,
    Ambiguous(Vec<[u8; 32]>),
    Found { digest: [u8; 32], oids: Vec<GitOid> },
}

/// Where a local `lookup_index` resolution obtained its hint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LookupSource {
    Index,
    Notebook(PathBuf),
}

impl LookupSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Notebook(_) => "notebook",
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Index => INDEX_REF.to_owned(),
            Self::Notebook(p) => format!("notebook {}", p.display()),
        }
    }
}

fn row_len(fmt: ObjectFormat) -> usize {
    32 + fmt.oid_len()
}

/// Encode `IndexRow` records for one shard into canonical `GBIX` v3 binary format (`b31`,
/// aligned full 32-byte digest rows: 52 B SHA-1 / 64 B SHA-256).
pub fn encode_shard(fmt: ObjectFormat, shard_byte: u8, entries: &[IndexRow]) -> Result<Vec<u8>, BoltError> {
    if entries.is_empty() {
        return Err(BoltError::policy(format!("refusing to encode empty index shard {shard_byte:02x}")));
    }
    for e in entries {
        if e.digest[0] != shard_byte {
            return Err(BoltError::policy(format!("index entry digest {:02x}.. does not belong in shard {shard_byte:02x}", e.digest[0])));
        }
        if e.oid.format() != fmt {
            return Err(BoltError::policy(format!("index entry OID format {} does not match shard format {}", e.oid.format().as_str(), fmt.as_str())));
        }
    }
    let mut rows = entries.to_vec();
    rows.sort_unstable_by(|a, b| a.digest.cmp(&b.digest).then_with(|| a.oid.as_bytes().cmp(b.oid.as_bytes())));
    rows.dedup_by(|later, kept| later.digest == kept.digest && later.oid == kept.oid);
    let total = HEADER_LEN + rows.len() * row_len(fmt);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(SHARD_MAGIC);
    out.push(SHARD_VERSION);
    out.push(B31_PROFILE_BYTE);
    out.push(fmt.oid_len() as u8);
    out.push(shard_byte);
    for r in rows {
        out.extend_from_slice(&r.digest);
        out.extend_from_slice(r.oid.as_bytes());
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn validate_shard(raw: &[u8], fmt: ObjectFormat, shard_byte: u8) -> Result<usize, BoltError> {
    if raw.len() < HEADER_LEN {
        return Err(BoltError::policy(format!("truncated index shard header ({} bytes)", raw.len())));
    }
    if &raw[0..4] != SHARD_MAGIC {
        return Err(BoltError::policy("invalid index shard magic"));
    }
    if raw[4] == RETIRED_V2_VERSION {
        return Err(BoltError::policy("retired GBIX v2 commit lookup index (pre-b31); run `git bolt index update --rebuild` to rebuild for b31"));
    }
    if raw[4] != SHARD_VERSION {
        return Err(BoltError::policy(format!(
            "unsupported index shard version {} (expected {SHARD_VERSION}; rerun `git bolt index update --rebuild`)",
            raw[4]
        )));
    }
    if raw[5] != B31_PROFILE_BYTE {
        return Err(BoltError::policy(format!("unsupported index shard profile ID {} (expected {B31_PROFILE_BYTE} for b31)", raw[5])));
    }
    if usize::from(raw[6]) != fmt.oid_len() {
        return Err(BoltError::policy(format!(
            "index shard OID length {} does not match repository format {} ({} bytes)",
            raw[6],
            fmt.as_str(),
            fmt.oid_len()
        )));
    }
    if raw[7] != shard_byte {
        return Err(BoltError::policy(format!("index shard byte {:02x} does not match path shard {shard_byte:02x}", raw[7])));
    }
    let body = &raw[HEADER_LEN..];
    let stride = row_len(fmt);
    if body.is_empty() || !body.len().is_multiple_of(stride) {
        return Err(BoltError::policy(format!("index shard {shard_byte:02x} body length {} is empty or not a multiple of row width {stride}", body.len())));
    }
    let count = body.len() / stride;
    for i in 0..count {
        let cur = &body[i * stride..(i + 1) * stride];
        if cur[0] != shard_byte {
            return Err(BoltError::policy(format!("index shard {shard_byte:02x} row {i} digest prefix {:02x} does not match shard", cur[0])));
        }
        if i > 0 {
            let prev = &body[(i - 1) * stride..i * stride];
            if prev >= cur {
                return Err(BoltError::policy(format!("index shard {shard_byte:02x} is unsorted or has duplicate key at row {i}")));
            }
        }
    }
    Ok(count)
}

/// Decode and strictly validate every row in a `GBIX` v3 commit-index shard blob.
pub fn decode_shard(raw: &[u8], fmt: ObjectFormat, shard_byte: u8) -> Result<Vec<IndexRow>, BoltError> {
    let count = validate_shard(raw, fmt, shard_byte)?;
    let stride = row_len(fmt);
    let body = &raw[HEADER_LEN..];
    let mut out = Vec::with_capacity(count);
    for row in body.chunks_exact(stride) {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&row[..32]);
        let oid = GitOid::from_bytes(&row[32..stride], fmt).map_err(BoltError::policy)?;
        out.push(IndexRow { digest, oid });
    }
    Ok(out)
}

/// Binary search a validated `GBIX` v3 commit-index shard blob for an exact or prefix
/// Crockford Base32 `b31` commit query (`8..=52` chars).
pub fn lookup_shard(raw: &[u8], fmt: ObjectFormat, query: &IndexQuery) -> Result<ShardLookup, BoltError> {
    let shard_byte = query.shard_byte();
    let count = validate_shard(raw, fmt, shard_byte)?;
    let stride = row_len(fmt);
    let body = &raw[HEADER_LEN..];
    let lo_key = &query.lo[..32];
    let hi_key = &query.hi[..32];

    let row_key = |idx: usize| -> &[u8] { &body[idx * stride..idx * stride + 32] };
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if row_key(mid) < lo_key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let mut matched_digest: Option<[u8; 32]> = None;
    let mut oids: Vec<GitOid> = Vec::new();
    let mut ambiguous: Vec<[u8; 32]> = Vec::new();
    for idx in lo..count {
        let row = &body[idx * stride..(idx + 1) * stride];
        let key = &row[..32];
        if key > hi_key {
            break;
        }
        let mut full_dig = [0u8; 32];
        full_dig.copy_from_slice(key);
        let first = *matched_digest.get_or_insert(full_dig);
        if first == full_dig {
            oids.push(GitOid::from_bytes(&row[32..stride], fmt).map_err(BoltError::policy)?);
        } else {
            if ambiguous.is_empty() {
                ambiguous.push(first);
            }
            if ambiguous.last() != Some(&full_dig) {
                ambiguous.push(full_dig);
                if ambiguous.len() >= MAX_AMBIGUOUS_REPORTED {
                    break;
                }
            }
        }
    }

    if !ambiguous.is_empty() {
        return Ok(ShardLookup::Ambiguous(ambiguous));
    }
    Ok(match matched_digest {
        None => ShardLookup::NotFound,
        Some(digest) => ShardLookup::Found { digest, oids },
    })
}

/// Options for `git bolt index update`.
#[derive(Clone, Debug, Default)]
pub struct UpdateOptions {
    pub rebuild: bool,
}

/// Summary of published changes returned by `update_index`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateSummary {
    pub index_commit: GitOid,
    pub updated: bool,
    pub incremental: bool,
    /// Commits newly published by this update (`0` when `updated == false`).
    pub new_commits: usize,
    /// Shards newly published by this update (`0` when `updated == false`).
    pub shards_written: usize,
    pub total_shards: usize,
}

/// Options for `git bolt index lookup`.
#[derive(Clone, Debug, Default)]
pub struct LookupOptions {
    pub hint_only: bool,
    pub allow_shallow: bool,
    pub strict: bool,
}

/// Verified or hint-only local resolution result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupResult {
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub source: LookupSource,
    pub verified: bool,
    pub exact: bool,
}

/// Options for `git bolt index fetch`.
#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    pub into_ref: Option<String>,
    pub strict: bool,
}

/// Verified remote fetch result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchResult {
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub into_ref: Option<String>,
    /// Shard blob bytes downloaded (`0` on an offline `--into` fast-path hit).
    pub shard_bytes: usize,
    pub partial_clone: bool,
}

fn ref_is_symbolic(repo: &GitRepo, refname: &str) -> Result<bool, BoltError> {
    let out = repo.run_output(["symbolic-ref", "-q", "--", refname]).map_err(BoltError::policy)?;
    Ok(out.status.success())
}

fn validate_target_ref(repo: &GitRepo, refname: &str) -> Result<(), BoltError> {
    if !refname.starts_with("refs/") || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid --into ref {:?}: must be a full ref under refs/", sanitize_for_tty(refname))));
    }
    let lower = refname.to_ascii_lowercase();
    if lower == "refs/bolt" || lower == INDEX_REF || lower.starts_with("refs/bolt/") {
        return Err(BoltError::policy(format!("--into ref {:?} must not target reserved refs/bolt/ namespace", sanitize_for_tty(refname))));
    }
    if crate::hex::extract_digest_pin_from_refname(refname).map_err(BoltError::policy)?.is_some() {
        return Err(BoltError::policy(format!("--into ref {:?} must not carry a digest-bound pin suffix", sanitize_for_tty(refname))));
    }
    let out = repo.run_output(["check-ref-format", refname]).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("invalid Git refname for --into: {:?}", sanitize_for_tty(refname))));
    }
    if ref_is_symbolic(repo, refname)? {
        return Err(BoltError::policy(format!("--into ref {:?} must be a direct ref, not a symbolic ref", sanitize_for_tty(refname))));
    }
    Ok(())
}

/// Where `refname` is in use by a worktree of this repository: checked out, or being rebased or
/// bisected. `git fetch` refuses to update such a branch, because moving it would leave that
/// worktree's index and files describing the old commit. A bare repository's own `HEAD` is not a
/// checkout, so it never counts.
fn branch_in_use_by_worktree(repo: &GitRepo, refname: &str) -> Result<Option<String>, BoltError> {
    let Some(short) = refname.strip_prefix("refs/heads/") else {
        return Ok(None);
    };
    let listing = run_git_checked(repo, &["worktree", "list", "--porcelain", "-z"], None, "git worktree list")?;
    let mut path = String::new();
    for field in listing.split(|&b| b == 0) {
        let field = String::from_utf8_lossy(field);
        if let Some(p) = field.strip_prefix("worktree ") {
            path = p.to_owned();
        } else if field.strip_prefix("branch ") == Some(refname) {
            return Ok(Some(format!("checked out at {}", sanitize_for_tty(&path))));
        }
    }
    let mut admin_dirs = vec![repo.common_dir.clone()];
    if let Ok(entries) = fs::read_dir(repo.common_dir.join("worktrees")) {
        admin_dirs.extend(entries.filter_map(Result::ok).map(|e| e.path()));
    }
    for dir in admin_dirs {
        for (file, what) in [("rebase-merge/head-name", "being rebased"), ("rebase-apply/head-name", "being rebased"), ("BISECT_START", "being bisected")] {
            let Ok(Some(raw)) = read_bounded_regular_bytes_opt(&dir.join(file), 4096, file) else {
                continue;
            };
            let named = String::from_utf8_lossy(&raw);
            let named = named.trim();
            if named == refname || named == short {
                return Ok(Some(format!("{what} in a worktree")));
            }
        }
    }
    Ok(None)
}

fn drain_bounded_stderr(stderr: Option<ChildStderr>) -> Vec<u8> {
    let mut kept = Vec::new();
    if let Some(mut s) = stderr {
        let _ = s.by_ref().take(MAX_STDERR_BYTES as u64).read_to_end(&mut kept);
        let _ = std::io::copy(&mut s, &mut std::io::sink());
    }
    kept
}

fn spawn_bounded_stderr(stderr: Option<ChildStderr>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || drain_bounded_stderr(stderr))
}

fn format_stderr(bytes: &[u8]) -> String {
    sanitize_for_tty(String::from_utf8_lossy(bytes).trim())
}

fn run_git_checked(repo: &GitRepo, args: &[&str], stdin: Option<&[u8]>, label: &str) -> Result<Vec<u8>, BoltError> {
    let out = match stdin {
        Some(inp) => repo.run_output_with_input(args, inp),
        None => repo.run_output(args),
    }
    .map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("{label} failed: {}", format_stderr(&out.stderr))));
    }
    Ok(out.stdout)
}

fn parse_oid_lines(raw: &[u8], fmt: ObjectFormat) -> Result<Vec<GitOid>, BoltError> {
    String::from_utf8_lossy(raw).lines().map(str::trim).filter(|s| !s.is_empty()).map(|s| GitOid::from_hex(s, fmt).map_err(BoltError::policy)).collect()
}

/// Run a Git command discarding stdout and synchronously capturing up to 8 KiB of sanitized stderr.
fn run_bounded_status_stderr(mut cmd: Command, args: &[&str], label: &str) -> Result<(bool, String), BoltError> {
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn {label}: {e}")))?;
    let err_bytes = drain_bounded_stderr(child.stderr.take());
    let status = child.wait().map_err(|e| BoltError::policy(format!("wait {label}: {e}")))?;
    Ok((status.success(), format_stderr(&err_bytes)))
}

/// Bounded capture of a subprocess's stdout (kills and reaps child immediately on overflow).
fn run_bounded_stdout(mut cmd: Command, args: &[&str], limit: usize, label: &str) -> Result<Vec<u8>, BoltError> {
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn {label}: {e}")))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy(format!("missing stdout pipe for {label}")))?;
    let err_h = spawn_bounded_stderr(child.stderr.take());
    let mut buf = Vec::new();
    let res = match stdout.take(limit.saturating_add(1) as u64).read_to_end(&mut buf) {
        Err(e) => Err(format!("read {label}: {e}")),
        Ok(_) if buf.len() > limit => Err(format!("{label} output exceeded {limit}-byte limit")),
        Ok(_) => Ok(buf),
    };
    if res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let err_bytes = err_h.join().unwrap_or_default();
    let buf = res.map_err(BoltError::policy)?;
    let status = status.map_err(|e| BoltError::policy(format!("wait {label}: {e}")))?;
    if !status.success() {
        return Err(BoltError::policy(format!("{label} failed: {}", format_stderr(&err_bytes))));
    }
    Ok(buf)
}

/// Hardened single-command `git cat-file --batch` shard blob reader:
/// validates `type == "blob"`, exact shard stride divisibility, and the 8-byte `"GBIX"` v2
/// header BEFORE allocating the body via fallible `try_reserve_exact`, killing/reaping the
/// child immediately on any framing, header, or allocation failure.
fn read_shard_blob_in(mut cmd: Command, spec: &str, fmt: ObjectFormat, shard_byte: u8) -> Result<Option<Vec<u8>>, BoltError> {
    if spec.contains('\n') || spec.contains('\r') || spec.contains('\0') {
        return Err(BoltError::policy("invalid object spec containing control bytes"));
    }
    cmd.args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn git cat-file --batch: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| BoltError::policy("missing stdin for git cat-file --batch"))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy("missing stdout for git cat-file --batch"))?;
    let err_h = spawn_bounded_stderr(child.stderr.take());

    let res = (|| -> Result<Option<Vec<u8>>, String> {
        stdin.write_all(spec.as_bytes()).and_then(|()| stdin.write_all(b"\n")).map_err(|e| format!("write git cat-file --batch: {e}"))?;
        drop(stdin);
        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        (&mut reader).take(512).read_line(&mut header).map_err(|e| format!("read git cat-file header: {e}"))?;
        if !header.ends_with('\n') {
            return Err("truncated or oversized git cat-file --batch header".to_owned());
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.ends_with(" missing") {
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split(' ').collect();
        if parts.len() != 3 {
            return Err(format!("unexpected git cat-file header {trimmed:?}"));
        }
        if parts[1] != "blob" {
            return Err(format!("expected blob for index shard {spec:?}, got {}", parts[1]));
        }
        let size: usize = parts[2]
            .parse::<u64>()
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n <= MAX_SHARD_BYTES)
            .ok_or_else(|| format!("invalid or oversized index shard {shard_byte:02x} size {:?} (max {MAX_SHARD_BYTES} bytes)", parts[2]))?;
        if size < HEADER_LEN {
            return Err(format!("invalid index shard {shard_byte:02x} size {size} (must be >= {HEADER_LEN})"));
        }
        // Validate the 8-byte GBIX header on the stack BEFORE row-width check or allocation
        // so retired GBIX v2 shards (51/63 B rows) always report the rebuild instruction!
        let mut hdr = [0u8; HEADER_LEN];
        reader.read_exact(&mut hdr).map_err(|e| format!("read index shard header: {e}"))?;
        if &hdr[0..4] != SHARD_MAGIC {
            return Err(format!("invalid index shard {shard_byte:02x} magic"));
        }
        if hdr[4] == RETIRED_V2_VERSION {
            return Err("retired GBIX v2 commit lookup index (pre-b31); run `git bolt index update --rebuild` to rebuild for b31".to_owned());
        }
        if hdr[4] != SHARD_VERSION || hdr[5] != B31_PROFILE_BYTE || hdr[6] != fmt.oid_len() as u8 || hdr[7] != shard_byte {
            return Err(format!("invalid index shard {shard_byte:02x} GBIX v3 (b31) header"));
        }
        let stride = row_len(fmt);
        if size == HEADER_LEN || !(size - HEADER_LEN).is_multiple_of(stride) {
            return Err(format!("invalid index shard {shard_byte:02x} size {size} (must be > {HEADER_LEN} and aligned to {stride}-byte rows)"));
        }
        let mut body = Vec::new();
        body.try_reserve_exact(size).map_err(|_| format!("out of memory allocating {size}-byte index shard"))?;
        body.extend_from_slice(&hdr);
        let mut remaining = size - HEADER_LEN;
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            reader.read_exact(&mut chunk[..want]).map_err(|e| format!("read index shard body ({size} bytes): {e}"))?;
            body.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
        let mut lf = [0u8; 1];
        reader.read_exact(&mut lf).map_err(|e| format!("read index shard trailer: {e}"))?;
        if lf[0] != b'\n' {
            return Err("malformed git cat-file --batch trailer".to_owned());
        }
        Ok(Some(body))
    })();

    if res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let err_bytes = err_h.join().unwrap_or_default();
    let body = res.map_err(BoltError::policy)?;
    let status = status.map_err(|e| BoltError::policy(format!("wait git cat-file --batch: {e}")))?;
    if !status.success() {
        return Err(BoltError::policy(format!("git cat-file --batch failed: {}", format_stderr(&err_bytes))));
    }
    Ok(body)
}

/// Strictly validate NUL-delimited `git ls-tree --full-tree -z` output for the flat 1-level
/// `<00..ff>` index root tree. Non-`<00..ff>` entries (including non-UTF-8 or newline-bearing
/// filenames) are ignored by v1 readers as the forward-compatibility extension point; returns
/// `(shards, has_extension_entries)`.
fn parse_index_tree_ex(raw: &[u8], fmt: ObjectFormat) -> Result<(BTreeMap<u8, GitOid>, bool), BoltError> {
    let mut shards = BTreeMap::new();
    let has_extensions = false;
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            return Err(BoltError::policy("malformed index ls-tree record"));
        };
        let (meta_bytes, name_bytes) = (&rec[..tab], &rec[tab + 1..]);
        if name_bytes.len() != 2 || !name_bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(BoltError::policy(format!(
                "unexpected entry {:?} in index root tree (GBIX v3 allows flat <00..ff> shards only)",
                sanitize_for_tty(&String::from_utf8_lossy(name_bytes))
            )));
        }
        let name = std::str::from_utf8(name_bytes).expect("validated ASCII lowercase hex");
        let meta = std::str::from_utf8(meta_bytes).map_err(|_| BoltError::policy("non-UTF-8 index tree metadata"))?;
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() != 3 || parts[0] != "100644" || parts[1] != "blob" {
            return Err(BoltError::policy(format!("unexpected non-blob shard entry in index tree: {} {name}", sanitize_for_tty(meta))));
        }
        let shard = u8::from_str_radix(name, 16).expect("validated hex");
        let oid = GitOid::from_hex(parts[2], fmt).map_err(BoltError::policy)?;
        if shards.insert(shard, oid).is_some() {
            return Err(BoltError::policy(format!("duplicate shard {name} in index tree")));
        }
    }
    Ok((shards, has_extensions))
}

fn parse_index_tree(raw: &[u8], fmt: ObjectFormat) -> Result<BTreeMap<u8, GitOid>, BoltError> {
    Ok(parse_index_tree_ex(raw, fmt)?.0)
}

fn read_index_shards(repo: &GitRepo, index_commit: &GitOid) -> Result<(BTreeMap<u8, GitOid>, bool), BoltError> {
    let raw = run_bounded_stdout(repo.cmd(), &["ls-tree", "--full-tree", "-z", &index_commit.to_hex()], MAX_TREE_LIST_BYTES, "git ls-tree (index)")?;
    parse_index_tree_ex(&raw, repo.object_format)
}

#[derive(Clone, Debug)]
struct IndexCheckpoint {
    index_commit: GitOid,
    tips: Vec<GitOid>,
}

fn checkpoint_path(repo: &GitRepo) -> PathBuf {
    repo.common_dir.join("bolt-index.state")
}

fn load_checkpoint(repo: &GitRepo) -> Option<IndexCheckpoint> {
    let raw = read_bounded_regular_bytes_opt(&checkpoint_path(repo), MAX_CHECKPOINT_BYTES, "index checkpoint").ok()??;
    let text = std::str::from_utf8(&raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != CHECKPOINT_HEADER {
        return None;
    }
    let index_commit = GitOid::from_hex(lines.next()?.strip_prefix("commit=")?, repo.object_format).ok()?;
    let mut tips = Vec::new();
    for line in lines {
        tips.push(GitOid::from_hex(line.strip_prefix("tip=")?, repo.object_format).ok()?);
    }
    Some(IndexCheckpoint { index_commit, tips })
}

fn save_checkpoint(repo: &GitRepo, cp: &IndexCheckpoint) {
    let mut buf = format!("{CHECKPOINT_HEADER}\ncommit={}\n", cp.index_commit.to_hex());
    for tip in &cp.tips {
        buf.push_str("tip=");
        buf.push_str(&tip.to_hex());
        buf.push('\n');
    }
    let _ = atomic_write_new_file(&checkpoint_path(repo), true, |w| w.write_all(buf.as_bytes()).map_err(|e| format!("write index checkpoint: {e}")));
}

fn resolve_exact_ref_opt(repo: &GitRepo, refname: &str) -> Result<Option<GitOid>, BoltError> {
    if ref_is_symbolic(repo, refname)? {
        return Err(BoltError::policy(format!("ref {:?} must be a direct ref, not a symbolic ref", sanitize_for_tty(refname))));
    }
    Ok(repo.for_each_ref_oid(Some(refname)).map_err(BoltError::policy)?.into_iter().find_map(|(n, o)| (n == refname).then_some(o)))
}

/// Verify in ONE batched `git cat-file --batch-check` subprocess which OIDs exist as commits.
fn existing_commit_mask(repo: &GitRepo, oids: &[GitOid]) -> Result<Vec<bool>, BoltError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stdin = String::with_capacity(oids.len() * (repo.object_format.hex_len() + 1));
    for oid in oids {
        stdin.push_str(&oid.to_hex());
        stdin.push('\n');
    }
    let stdout = run_git_checked(repo, &["cat-file", "--batch-check=%(objecttype)"], Some(stdin.as_bytes()), "git cat-file --batch-check")?;
    let lines: Vec<&str> = std::str::from_utf8(&stdout).map_err(|_| BoltError::policy("non-UTF-8 batch-check output"))?.lines().collect();
    if lines.len() != oids.len() {
        return Err(BoltError::policy(format!("git cat-file --batch-check returned {} lines for {} OIDs", lines.len(), oids.len())));
    }
    Ok(lines.into_iter().map(|t| t.trim() == "commit").collect())
}

/// Collect commits reachable from `refs/heads/*` and `refs/tags/*` (excluding detached `HEAD`).
fn collect_user_commit_tips(repo: &mut GitRepo) -> Result<Vec<GitOid>, BoltError> {
    let mut tips = BTreeSet::new();
    for (pattern, allow_non_commit) in [(Some("refs/heads"), false), (Some("refs/tags"), true)] {
        for (refname, oid) in repo.for_each_ref_oid(pattern).map_err(BoltError::policy)? {
            match crate::chain::peel_to_commit_oid(repo, &oid) {
                Ok(commit) => {
                    tips.insert(commit);
                }
                Err(e) if allow_non_commit && e.kind == crate::chain::ChainErrorKind::NotACommit => {}
                Err(e) => return Err(BoltError::from(e).prefix(format_args!("ref {}", sanitize_for_tty(&refname)))),
            }
        }
    }
    Ok(tips.into_iter().collect())
}

fn rev_list_commits(repo: &GitRepo, include: &[GitOid], exclude: &[GitOid], max_count: Option<usize>) -> Result<Vec<GitOid>, BoltError> {
    if include.is_empty() {
        return Ok(Vec::new());
    }
    let mut stdin_buf = String::new();
    for oid in include {
        stdin_buf.push_str(&oid.to_hex());
        stdin_buf.push('\n');
    }
    for oid in exclude {
        stdin_buf.push('^');
        stdin_buf.push_str(&oid.to_hex());
        stdin_buf.push('\n');
    }
    let max_arg = max_count.map(|n| format!("--max-count={n}"));
    let mut args = vec!["rev-list", "--stdin"];
    if let Some(ref a) = max_arg {
        args.push(a);
    }
    let stdout = run_git_checked(repo, &args, Some(stdin_buf.as_bytes()), "git rev-list")?;
    parse_oid_lines(&stdout, repo.object_format)
}

fn hash_shard_files_batched(repo: &GitRepo, shard_dir: &Path, shards: &[u8]) -> Result<Vec<GitOid>, BoltError> {
    if shards.is_empty() {
        return Ok(Vec::new());
    }
    let mut all_oids = Vec::with_capacity(shards.len());
    // Chunk into batches of 32 so Windows' 32 KiB CreateProcessW command-line limit is never hit.
    for batch in shards.chunks(32) {
        let out = repo
            .cmd()
            .args(["hash-object", "-w", "--no-filters", "--"])
            .args(batch.iter().map(|s| shard_dir.join(format!("{s:02x}"))))
            .output()
            .map_err(|e| BoltError::policy(format!("spawn git hash-object: {e}")))?;
        if !out.status.success() {
            return Err(BoltError::policy(format!("git hash-object failed: {}", format_stderr(&out.stderr))));
        }
        let oids = parse_oid_lines(&out.stdout, repo.object_format)?;
        if oids.len() != batch.len() {
            return Err(BoltError::policy(format!("git hash-object returned {} OIDs for {} shards", oids.len(), batch.len())));
        }
        all_oids.extend(oids);
    }
    Ok(all_oids)
}

fn write_root_tree(repo: &GitRepo, shards: &BTreeMap<u8, GitOid>) -> Result<GitOid, BoltError> {
    let mut buf = String::new();
    for (&shard, oid) in shards {
        buf.push_str("100644 blob ");
        buf.push_str(&oid.to_hex());
        buf.push('\t');
        buf.push_str(&format!("{shard:02x}\n"));
    }
    let out = run_git_checked(repo, &["mktree"], Some(buf.as_bytes()), "git mktree")?;
    GitOid::from_hex(String::from_utf8_lossy(&out).trim(), repo.object_format).map_err(BoltError::policy)
}

fn write_deterministic_index_commit(repo: &GitRepo, root_tree: &GitOid) -> Result<GitOid, BoltError> {
    let raw = format!(
        "tree {}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v3 (b31)\n",
        root_tree.to_hex()
    );
    let out = run_git_checked(repo, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw.as_bytes()), "git hash-object -t commit")?;
    GitOid::from_hex(String::from_utf8_lossy(&out).trim(), repo.object_format).map_err(BoltError::policy)
}

/// Detected format version of an existing `refs/bolt/index` ref (for `git bolt migrate`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexVersion {
    V3,
    RetiredV2,
    Unknown,
}

/// Inspect the shard version of `refs/bolt/index` without modifying the repository.
pub fn inspect_index_version(repo: &GitRepo) -> Result<Option<IndexVersion>, BoltError> {
    let Some(idx_oid) = resolve_exact_ref_opt(repo, INDEX_REF)? else {
        return Ok(None);
    };
    match read_index_shards(repo, &idx_oid) {
        Ok((shards, _)) => {
            let Some((&shard_byte, &blob_oid)) = shards.iter().next() else {
                return Ok(Some(IndexVersion::V3));
            };
            match read_shard_blob_in(repo.cmd(), &blob_oid.to_hex(), repo.object_format, shard_byte) {
                Ok(Some(_)) => Ok(Some(IndexVersion::V3)),
                Err(e) if e.message().contains("retired GBIX v2") => Ok(Some(IndexVersion::RetiredV2)),
                _ => Ok(Some(IndexVersion::Unknown)),
            }
        }
        Err(_) => Ok(Some(IndexVersion::Unknown)),
    }
}

/// Build or incrementally update the canonical 256-way sharded b31 commit lookup index at `refs/bolt/index`.
pub fn update_index(repo: &mut GitRepo, opts: &UpdateOptions) -> Result<UpdateSummary, BoltError> {
    if repo.has_shallow_grafts() {
        return Err(BoltError::policy("cannot build BLAKE3 index in a shallow clone (unshallow first)"));
    }
    let tips = collect_user_commit_tips(repo)?;
    let existing_commit = resolve_exact_ref_opt(repo, INDEX_REF)?;

    let (incremental, mut shards, target_commits) = if !opts.rebuild
        && let Some(idx_oid) = existing_commit
        && let Some(cp) = load_checkpoint(repo)
        && cp.index_commit == idx_oid
        && let Ok((shard_map, false)) = read_index_shards(repo, &idx_oid)
        && (if cp.tips.is_empty() {
            shard_map.is_empty()
        } else {
            !shard_map.is_empty()
                && existing_commit_mask(repo, &cp.tips).is_ok_and(|m| m.into_iter().all(|b| b))
                && rev_list_commits(repo, &cp.tips, &tips, Some(1))?.is_empty()
        }) {
        let delta = rev_list_commits(repo, &tips, &cp.tips, None)?;
        (true, shard_map, delta)
    } else {
        let all = rev_list_commits(repo, &tips, &[], None)?;
        (false, BTreeMap::new(), all)
    };

    if incremental && target_commits.is_empty() {
        let idx_oid = existing_commit.expect("checked Some");
        return Ok(UpdateSummary { index_commit: idx_oid, updated: false, incremental: true, new_commits: 0, shards_written: 0, total_shards: shards.len() });
    }

    let ctx = ContextKeys::new();
    let mut dirty: BTreeMap<u8, Vec<IndexRow>> = BTreeMap::new();
    for reuse in [true, false] {
        dirty.clear();
        let mut session = VerifySession::hook(repo, Scope::Storage, reuse);
        for oid in &target_commits {
            let h3 = if let Some((_, Some(cached_h3))) = session.cached_commit_ids(oid) {
                Some(cached_h3)
            } else {
                let rep = inspect_commit_chain_in_session_oid(repo, &ctx, oid, None, true, &mut session).map_err(BoltError::from)?;
                if let Some(msg) = rep.status.failure_message() {
                    return Err(BoltError::stated_digest(format!("refusing to index commit {} with invalid BLAKE3 commitment: {msg}", oid.to_hex())));
                }
                session.links(oid).and_then(|l| l.digest)
            };
            let Some(d3) = h3 else {
                return Err(BoltError::policy(format!(
                    "could not compute canonical BLAKE3 digest for commit {} (incomplete or shallow history)",
                    oid.to_hex()
                )));
            };
            let dig = *d3.as_bytes();
            dirty.entry(dig[0]).or_default().push(IndexRow { digest: dig, oid: *oid });
        }
        if reuse && session.needs_replay() {
            continue;
        }
        session.into_cache().persist_stamp();
        break;
    }

    let fmt = repo.object_format;
    // Validate untouched carried-over shards on incremental updates; rebuild automatically on any corrupt/missing shard.
    if incremental {
        for (&shard, prev_oid) in &shards {
            if dirty.contains_key(&shard) {
                continue;
            }
            let valid =
                read_shard_blob_in(repo.cmd(), &prev_oid.to_hex(), fmt, shard).ok().flatten().is_some_and(|raw| validate_shard(&raw, fmt, shard).is_ok());
            if !valid {
                return update_index(repo, &UpdateOptions { rebuild: true });
            }
        }
    }

    let tmp = TempDirGuard::create("gbix-write").map_err(BoltError::policy)?;
    let mut pending_shards: Vec<u8> = Vec::with_capacity(dirty.len());

    for (shard, mut added) in dirty {
        if let Some(prev_oid) = shards.get(&shard) {
            let raw = match read_shard_blob_in(repo.cmd(), &prev_oid.to_hex(), fmt, shard) {
                Ok(Some(b)) => b,
                _ => return update_index(repo, &UpdateOptions { rebuild: true }),
            };
            let mut prev = match decode_shard(&raw, fmt, shard) {
                Ok(p) => p,
                Err(_) => return update_index(repo, &UpdateOptions { rebuild: true }),
            };
            prev.append(&mut added);
            added = prev;
        }
        let encoded = encode_shard(fmt, shard, &added)?;
        fs::write(tmp.path().join(format!("{shard:02x}")), &encoded).map_err(|e| BoltError::policy(format!("write temp shard: {e}")))?;
        pending_shards.push(shard);
    }

    let shards_written = pending_shards.len();
    let written_oids = hash_shard_files_batched(repo, tmp.path(), &pending_shards)?;
    drop(tmp);
    for (shard, oid) in pending_shards.into_iter().zip(written_oids) {
        shards.insert(shard, oid);
    }

    let root_tree = write_root_tree(repo, &shards)?;
    let index_commit = write_deterministic_index_commit(repo, &root_tree)?;

    if existing_commit == Some(index_commit) {
        save_checkpoint(repo, &IndexCheckpoint { index_commit, tips });
        return Ok(UpdateSummary { index_commit, updated: false, incremental, new_commits: 0, shards_written: 0, total_shards: shards.len() });
    }

    let expected_old = existing_commit.map_or_else(|| "0".repeat(fmt.hex_len()), |o| o.to_hex());
    let new_hex = index_commit.to_hex();
    run_git_checked(repo, &["update-ref", "--no-deref", INDEX_REF, &new_hex, &expected_old], None, &format!("publish {INDEX_REF}"))?;

    save_checkpoint(repo, &IndexCheckpoint { index_commit, tips });
    Ok(UpdateSummary { index_commit, updated: true, incremental, new_commits: target_commits.len(), shards_written, total_shards: shards.len() })
}

enum CandidateOutcome {
    Verified(GitOid),
    Mismatch(BoltError),
    Policy(BoltError),
}

fn verify_candidate_commit(
    repo: &mut GitRepo,
    expected_digest: &[u8; 32],
    oid: &GitOid,
    no_shallow: bool,
    strict: bool,
) -> Result<Option<BoltError>, BoltError> {
    let oid_hex = oid.to_hex();
    let exp_b31 = B31Digest::from_bytes(*expected_digest);
    let (report, links) = inspect_revision_links(repo, &oid_hex, None, Some(&exp_b31), no_shallow, false)?;
    if let Some(msg) = report.status.failure_message() {
        return Ok(Some(BoltError::stated_digest(format!("index candidate {oid_hex} disagrees with b3:{}: {msg}", exp_b31.to_crockford()))));
    }
    if strict && report.status != CommitmentStatus::Verified {
        return Err(BoltError::policy(format!("commit {oid_hex} lacks strict BLAKE3 headers (status: {})", report.status.kind_name())));
    }
    match links.and_then(|l| l.digest) {
        Some(d) if d == exp_b31 => Ok(None),
        Some(d) => {
            Ok(Some(BoltError::stated_digest(format!("index candidate {oid_hex} computed b3:{} instead of b3:{}", d.to_crockford(), exp_b31.to_crockford()))))
        }
        None => Err(BoltError::policy(format!("could not verify b3 digest for candidate {oid_hex} (incomplete or shallow history)"))),
    }
}

/// Fail-closed candidate verification: returns on the first verified candidate, skipping
/// mismatched untrusted index hints so valid later multi-OID candidates can succeed.
/// If NO candidate verifies, returns the first digest mismatch (exit 2) before policy errors (exit 1).
fn verify_candidates_locally(
    repo: &mut GitRepo,
    digest: &[u8; 32],
    oids: &[GitOid],
    no_shallow: bool,
    strict: bool,
    hint_suggestion: bool,
) -> Result<GitOid, BoltError> {
    let present = existing_commit_mask(repo, oids)?;
    let mut first_mismatch: Option<BoltError> = None;
    let mut first_policy_err: Option<BoltError> = None;
    for (oid, is_commit) in oids.iter().zip(present) {
        if !is_commit {
            continue;
        }
        let outcome = match verify_candidate_commit(repo, digest, oid, no_shallow, strict) {
            Ok(None) => CandidateOutcome::Verified(*oid),
            Ok(Some(m)) => CandidateOutcome::Mismatch(m),
            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
            Err(e) => CandidateOutcome::Policy(e),
        };
        match outcome {
            CandidateOutcome::Verified(ok_oid) => return Ok(ok_oid),
            CandidateOutcome::Mismatch(m) => {
                if first_mismatch.is_none() {
                    first_mismatch = Some(m);
                }
            }
            CandidateOutcome::Policy(e) => {
                if first_policy_err.is_none() {
                    first_policy_err = Some(e);
                }
            }
        }
    }
    Err(first_mismatch.or(first_policy_err).unwrap_or_else(|| {
        let suffix = if hint_suggestion { " (pass `--hint-only` to inspect unverified hints)" } else { "" };
        BoltError::policy(format!("no locally available commit could be verified for b3:{}{suffix}", to_crockford_32(digest)))
    }))
}

fn group_notebook_matches(matches: Vec<([u8; 32], GitOid)>) -> ShardLookup {
    if matches.is_empty() {
        return ShardLookup::NotFound;
    }
    let mut by_dig: BTreeMap<[u8; 32], Vec<GitOid>> = BTreeMap::new();
    for (d, oid) in matches {
        by_dig.entry(d).or_default().push(oid);
    }
    if by_dig.len() > 1 {
        return ShardLookup::Ambiguous(by_dig.keys().take(MAX_AMBIGUOUS_REPORTED).copied().collect());
    }
    let (digest, mut oids) = by_dig.into_iter().next().expect("non-empty");
    oids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    oids.dedup();
    ShardLookup::Found { digest, oids }
}

/// Resolve a Crockford Base32 BLAKE3 commit ID (or unambiguous `8..=52`-char prefix) to a native Git OID
/// using `refs/bolt/index`, falling back to the local pure-binary Observation Notebook when
/// `refs/bolt/index` is absent or does not contain the commit yet.
pub fn lookup_index(repo: &mut GitRepo, query: &IndexQuery, opts: &LookupOptions) -> Result<LookupResult, BoltError> {
    if opts.hint_only && (opts.strict || opts.allow_shallow) {
        return Err(BoltError::policy("`--hint-only` cannot be combined with `--strict` or `--allow-shallow`"));
    }
    let mut lookup = ShardLookup::NotFound;
    let mut source = LookupSource::Index;
    if let Some(idx_oid) = resolve_exact_ref_opt(repo, INDEX_REF)? {
        let (mut shards, _) = read_index_shards(repo, &idx_oid)?;
        if let Some(blob_oid) = shards.remove(&query.shard_byte()) {
            let raw = read_shard_blob_in(repo.cmd(), &blob_oid.to_hex(), repo.object_format, query.shard_byte())?
                .ok_or_else(|| BoltError::policy(format!("missing index shard blob {} in {INDEX_REF}", blob_oid.to_hex())))?;
            lookup = lookup_shard(&raw, repo.object_format, query)?;
        }
    }
    // For prefix queries, check local Notebook ambiguity even when `refs/bolt/index` found a match
    // so an untrusted/stale index cannot hide another distinct digest sharing the same prefix!
    let mut ambig_cross_source = false;
    if !query.is_exact()
        && let ShardLookup::Found { digest: idx_dig, .. } = &lookup
        && let Ok(nb_path) = Notebook::default_path()
        && let Ok(nb_matches) = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)
    {
        let mut distinct: BTreeSet<[u8; 32]> = BTreeSet::new();
        distinct.insert(*idx_dig);
        for (d, _) in nb_matches {
            if d != *idx_dig {
                ambig_cross_source = true;
            }
            distinct.insert(d);
        }
        if distinct.len() > 1 {
            lookup = ShardLookup::Ambiguous(distinct.into_iter().take(MAX_AMBIGUOUS_REPORTED).collect());
        }
    }
    if matches!(lookup, ShardLookup::NotFound) {
        let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
        let matches = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)?;
        let nb_res = group_notebook_matches(matches);
        if !matches!(nb_res, ShardLookup::NotFound) {
            lookup = nb_res;
            source = LookupSource::Notebook(nb_path);
        }
    }

    let (mut digest, oids) = match lookup {
        ShardLookup::NotFound => {
            return Err(BoltError::policy(format!("no commit matching {} found in {INDEX_REF} or local notebook", query.display_id())));
        }
        ShardLookup::Ambiguous(digs) => {
            let formatted: Vec<String> = digs.iter().map(|d| format!("b3:{}", to_crockford_32(d))).collect();
            let where_desc = if ambig_cross_source { format!("across {INDEX_REF} and local notebook") } else { format!("in {}", source.describe()) };
            return Err(BoltError::policy(format!("ambiguous BLAKE3 prefix {} {where_desc}; matches include: {}", query.display_id(), formatted.join(", "))));
        }
        ShardLookup::Found { digest, oids } => (digest, oids),
    };

    let git_oid = if opts.hint_only {
        oids[0]
    } else {
        match verify_candidates_locally(repo, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
            Ok(oid) => oid,
            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
            Err(index_err) => {
                if matches!(source, LookupSource::Index) {
                    let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
                    let matches = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)?;
                    if let ShardLookup::Found { digest: nb_dig, oids: nb_oids } = group_notebook_matches(matches) {
                        match verify_candidates_locally(repo, &nb_dig, &nb_oids, !opts.allow_shallow, opts.strict, true) {
                            Ok(oid) => {
                                digest = nb_dig;
                                source = LookupSource::Notebook(nb_path);
                                oid
                            }
                            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
                            Err(_) => return Err(index_err),
                        }
                    } else {
                        return Err(index_err);
                    }
                } else {
                    return Err(index_err);
                }
            }
        }
    };
    Ok(LookupResult { digest, git_oid, source, verified: !opts.hint_only, exact: query.is_exact() })
}

fn isolated_scratch_git(real_git: &Path, scratch_dir: &Path, allow_promisor_blob: bool) -> Command {
    let mut cmd = scrubbed_git_cmd(real_git, Some(scratch_dir));
    cmd.env("GIT_TERMINAL_PROMPT", "0").args([
        "-c",
        &format!("core.hooksPath={NULL_GIT_CONFIG}"),
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "fetch.recurseSubmodules=false",
    ]);
    if allow_promisor_blob {
        cmd.env("GIT_NO_LAZY_FETCH", "0");
    }
    cmd
}

fn strip_windows_verbatim_prefix(s: String) -> String {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s
    }
}

fn resolve_fetch_location(repo: &GitRepo, remote_or_url: &str) -> Result<String, BoltError> {
    let raw = match repo.run_output(["remote", "get-url", "--", remote_or_url]) {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let text = text.strip_suffix('\n').unwrap_or(&text);
            text.strip_suffix('\r').unwrap_or(text).to_owned()
        }
        _ => remote_or_url.to_owned(),
    };
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("resolved remote URL is empty or contains control bytes: {:?}", sanitize_for_tty(&raw))));
    }
    let looks_like_url = raw.contains("://");
    let looks_like_scp = !looks_like_url
        && !raw.starts_with('/')
        && !raw.starts_with("./")
        && !raw.starts_with("../")
        && raw.find(':').is_some_and(|colon| {
            let before = &raw[..colon];
            !before.is_empty() && !before.contains('/') && !before.contains('\\') && !(cfg!(windows) && before.len() == 1)
        });
    if looks_like_url || looks_like_scp {
        if raw.starts_with('-') {
            return Err(BoltError::policy(format!("resolved remote URL must not start with '-': {:?}", sanitize_for_tty(&raw))));
        }
        return Ok(raw);
    }
    let p = Path::new(&raw);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| BoltError::policy(format!("current_dir: {e}")))?;
        let candidate = cwd.join(p);
        if candidate.exists() { candidate } else { repo.work_tree().unwrap_or_else(|| repo.git_dir.clone()).join(p) }
    };
    let resolved = fs::canonicalize(&abs).unwrap_or(abs).to_string_lossy().into_owned();
    Ok(strip_windows_verbatim_prefix(resolved))
}

/// Fetch an untagged reachable commit from `remote_or_url` by its exact 52-char Crockford Base32 BLAKE3 ID.
pub fn fetch_index(repo: &mut GitRepo, remote_or_url: &str, query: &IndexQuery, opts: &FetchOptions) -> Result<FetchResult, BoltError> {
    let Some(exact_digest) = query.exact_digest() else {
        return Err(BoltError::policy(format!(
            "`git bolt index fetch` requires a full {B3_CROCKFORD_LEN}-char Crockford Base32 BLAKE3 digest (got {} chars)",
            query.prefix.len()
        )));
    };
    if remote_or_url.is_empty() || remote_or_url.starts_with('-') || remote_or_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid remote or URL {:?}", sanitize_for_tty(remote_or_url))));
    }
    let mut expected_into_old: Option<Option<GitOid>> = None;
    if let Some(into) = &opts.into_ref {
        validate_target_ref(repo, into)?;
        let existing_oid = resolve_exact_ref_opt(repo, into)?;
        expected_into_old = Some(existing_oid);
        if let Some(oid) = existing_oid
            && existing_commit_mask(repo, &[oid])?.first().copied().unwrap_or(false)
        {
            // SPEC §6.4 rule 2: probe existing `--into` commit WITHOUT an expected tip digest so
            // broken commitments on `--into` ALWAYS propagate exit 2, while clean tip-digest
            // inequality or policy/shallow misses fall through to remote fetch.
            let oid_hex = oid.to_hex();
            match inspect_revision_links(repo, &oid_hex, None, None, true, false) {
                Ok((report, links)) => {
                    if let Some(msg) = report.status.failure_message() {
                        return Err(BoltError::stated_digest(format!(
                            "existing --into ref {:?} ({oid_hex}) has invalid BLAKE3 commitment: {msg}",
                            sanitize_for_tty(into)
                        )));
                    }
                    let strict_ok = !opts.strict || report.status == CommitmentStatus::Verified;
                    if strict_ok && links.and_then(|l| l.digest) == Some(B31Digest::from_bytes(exact_digest)) {
                        return Ok(FetchResult { digest: exact_digest, git_oid: oid, into_ref: opts.into_ref.clone(), shard_bytes: 0, partial_clone: false });
                    }
                }
                Err(e) if e.kind() == FailureKind::PolicyOrInvalid => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(why) = branch_in_use_by_worktree(repo, into)? {
            return Err(BoltError::policy(format!("refusing to fetch into branch {:?} {why}", sanitize_for_tty(into))));
        }
    }

    let fetch_url = resolve_fetch_location(repo, remote_or_url)?;
    let scratch = TempDirGuard::create("gbix-fetch").map_err(BoltError::policy)?;
    let sdir = scratch.path();
    let run_scratch = |args: &[&str], label: &str| -> Result<Vec<u8>, BoltError> {
        run_bounded_stdout(isolated_scratch_git(&repo.real_git, sdir, false), args, MAX_TREE_LIST_BYTES, label)
    };
    run_scratch(&["init", "--bare", "-q", &format!("--object-format={}", repo.object_format.as_str())], "init scratch repo")?;
    run_scratch(&["remote", "add", "origin", "--", &fetch_url], "add scratch remote")?;
    run_scratch(&["config", "remote.origin.promisor", "true"], "configure scratch promisor")?;
    run_scratch(&["config", "remote.origin.partialclonefilter", "blob:none"], "configure scratch filter")?;

    let refspec = format!("+{INDEX_REF}:refs/bolt-fetch/index");
    let (partial_ok, _) = run_bounded_status_stderr(
        isolated_scratch_git(&repo.real_git, sdir, false),
        &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--filter=blob:none", "origin", &refspec],
        "partial fetch index",
    )?;
    let partial_clone = if partial_ok {
        let miss_raw = run_scratch(&["rev-list", "--objects", "--missing=print", "refs/bolt-fetch/index"], "check partial-clone omission")?;
        std::str::from_utf8(&miss_raw).unwrap_or("").lines().any(|l| l.starts_with('?'))
    } else {
        run_scratch(&["config", "--unset", "remote.origin.promisor"], "unset scratch promisor")?;
        run_scratch(&["config", "--unset", "remote.origin.partialclonefilter"], "unset scratch filter")?;
        let (full_ok, err_excerpt) = run_bounded_status_stderr(
            isolated_scratch_git(&repo.real_git, sdir, false),
            &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", &refspec],
            "fetch index",
        )?;
        if !full_ok {
            return Err(BoltError::policy(format!("failed to fetch index ref {INDEX_REF} from {:?}: {err_excerpt}", sanitize_for_tty(remote_or_url))));
        }
        false
    };

    let shard_name = query.shard_name();
    let ls_raw = run_scratch(&["ls-tree", "--full-tree", "-z", "refs/bolt-fetch/index"], "ls-tree index root")?;
    let mut remote_shards = parse_index_tree(&ls_raw, repo.object_format)?;
    let shard_blob_oid = remote_shards
        .remove(&query.shard_byte())
        .ok_or_else(|| BoltError::policy(format!("no commit matching {} in remote {INDEX_REF}", query.display_id())))?;

    let raw_shard =
        read_shard_blob_in(isolated_scratch_git(&repo.real_git, sdir, partial_clone), &shard_blob_oid.to_hex(), repo.object_format, query.shard_byte())?
            .ok_or_else(|| BoltError::policy(format!("failed to read remote index shard {shard_name}")))?;
    let shard_bytes = raw_shard.len();
    let (digest, candidates) = match lookup_shard(&raw_shard, repo.object_format, query)? {
        ShardLookup::Found { digest, oids } => (digest, oids),
        ShardLookup::NotFound => return Err(BoltError::policy(format!("no commit matching {} in remote {INDEX_REF}", query.display_id()))),
        ShardLookup::Ambiguous(_) => return Err(BoltError::policy(format!("ambiguous result in remote {INDEX_REF} for {}", query.display_id()))),
    };
    drop(scratch);

    const MAX_REMOTE_CANDIDATES: usize = 64;
    if candidates.len() > MAX_REMOTE_CANDIDATES {
        return Err(BoltError::policy(format!(
            "remote {INDEX_REF} lists {} candidates for {} (exceeds remote fetch limit {MAX_REMOTE_CANDIDATES})",
            candidates.len(),
            query.display_id()
        )));
    }
    let already_local = existing_commit_mask(repo, &candidates)?;
    let mut fetch_err: Option<BoltError> = None;
    let hooks_cfg = format!("core.hooksPath={NULL_GIT_CONFIG}");
    for (candidate, is_local) in candidates.iter().zip(already_local) {
        if is_local {
            continue;
        }
        let oid_hex = candidate.to_hex();
        let mut fetch_cmd = repo.cmd();
        fetch_cmd.env("GIT_BOLT_SKIP_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0");
        let fargs = [
            "-c",
            &hooks_cfg,
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "fetch.recurseSubmodules=false",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--",
            &fetch_url,
            &oid_hex,
        ];
        let (ok, err_excerpt) = run_bounded_status_stderr(fetch_cmd, &fargs, "git fetch candidate")?;
        if !ok && fetch_err.is_none() {
            fetch_err = Some(BoltError::policy(format!("failed to fetch candidate commit {oid_hex}: {err_excerpt}")));
        }
    }
    repo.refresh_state().map_err(BoltError::policy)?;

    let verified_oid = match verify_candidates_locally(repo, &digest, &candidates, true, opts.strict, false) {
        Ok(oid) => oid,
        Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
        Err(e) => return Err(fetch_err.unwrap_or(e)),
    };

    if let Some(into) = &opts.into_ref {
        let new_hex = verified_oid.to_hex();
        let old_opt = expected_into_old.flatten();
        if let Some(old_oid) = old_opt {
            if into.starts_with("refs/tags/") {
                let peeled = repo
                    .run_output(["rev-parse", "--verify", "--quiet", &format!("{}^{{commit}}", old_oid.to_hex())])
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| GitOid::from_hex(String::from_utf8_lossy(&o.stdout).trim(), repo.object_format).ok());
                if peeled == Some(verified_oid) {
                    // Existing annotated or lightweight tag already targets this verified commit: preserve it untouched.
                    return Ok(FetchResult { digest, git_oid: verified_oid, into_ref: opts.into_ref.clone(), shard_bytes: 0, partial_clone });
                }
                return Err(BoltError::policy(format!(
                    "refusing to overwrite existing tag {:?} ({}) with fetched commit {new_hex}",
                    sanitize_for_tty(into),
                    old_oid.to_hex()
                )));
            }
            if old_oid != verified_oid {
                let ff = repo.run_output(["merge-base", "--is-ancestor", &old_oid.to_hex(), &new_hex]).map_err(BoltError::policy)?.status.success();
                if !ff {
                    return Err(BoltError::policy(format!(
                        "refusing non-fast-forward update of {:?} ({} -> {new_hex})",
                        sanitize_for_tty(into),
                        old_oid.to_hex()
                    )));
                }
            }
        }
        let old_hex = old_opt.map_or_else(|| "0".repeat(repo.object_format.hex_len()), |o| o.to_hex());
        let reflog_msg = format!("bolt index fetch: b3:{}", to_crockford_32(&digest));
        run_git_checked(repo, &["update-ref", "-m", &reflog_msg, "--no-deref", into, &new_hex, &old_hex], None, &format!("git update-ref {into}"))?;
    }

    Ok(FetchResult { digest, git_oid: verified_oid, into_ref: opts.into_ref.clone(), shard_bytes, partial_clone })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_oid(fmt: ObjectFormat, byte: u8) -> GitOid {
        let raw = vec![byte; fmt.oid_len()];
        GitOid::from_bytes(&raw, fmt).unwrap()
    }

    fn mk_dig(shard: u8, b1: u8, b2: u8) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[0] = shard;
        d[1] = b1;
        d[2] = b2;
        d[31] = b2 ^ 0x55;
        d
    }

    #[test]
    fn index_v3_roundtrip_dedup_crockford_prefix_and_golden_bytes() {
        let g_dig = mk_dig(0xab, 0x10, 0x22);
        let g_oid = mk_oid(ObjectFormat::Sha1, 0x11);
        let golden = encode_shard(ObjectFormat::Sha1, 0xab, &[IndexRow { digest: g_dig, oid: g_oid }, IndexRow { digest: g_dig, oid: g_oid }]).unwrap();
        assert_eq!(golden.len(), 8 + 52);
        assert_eq!(&golden[0..8], &[b'G', b'B', b'I', b'X', 3, B31_PROFILE_BYTE, 20, 0xab]);
        assert_eq!(&golden[8..40], &g_dig);
        assert_eq!(&golden[40..60], g_oid.as_bytes());

        for fmt in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let d1 = mk_dig(0xab, 0x10, 0x22);
            let d2 = mk_dig(0xab, 0x10, 0x99);
            let d3 = mk_dig(0xab, 0xcd, 0x01);
            let o1 = mk_oid(fmt, 0x11);
            let o2 = mk_oid(fmt, 0x22);
            let o3 = mk_oid(fmt, 0x33);
            let raw = encode_shard(
                fmt,
                0xab,
                &[IndexRow { digest: d3, oid: o3 }, IndexRow { digest: d1, oid: o1 }, IndexRow { digest: d1, oid: o1 }, IndexRow { digest: d2, oid: o2 }],
            )
            .unwrap();
            assert_eq!(raw.len(), HEADER_LEN + 3 * (32 + fmt.oid_len()));
            let decoded = decode_shard(&raw, fmt, 0xab).unwrap();
            assert_eq!(decoded, vec![IndexRow { digest: d1, oid: o1 }, IndexRow { digest: d2, oid: o2 }, IndexRow { digest: d3, oid: o3 }]);

            let q_d2 = IndexQuery::parse(&to_crockford_32(&d2)).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_d2).unwrap(), ShardLookup::Found { digest: d2, oids: vec![o2] });

            // Ambiguous prefix (d1 and d1_sib share bytes 0..=30 -> share first 49 Crockford chars):
            let mut d1_sib = d1;
            d1_sib[31] ^= 0x01;
            let ambig_raw = encode_shard(fmt, 0xab, &[IndexRow { digest: d1, oid: o1 }, IndexRow { digest: d1_sib, oid: o2 }]).unwrap();
            let q_ambig = IndexQuery::parse(&to_crockford_32(&d1)[..12]).unwrap();
            let mut exp_ambig = vec![d1, d1_sib];
            exp_ambig.sort_unstable();
            assert_eq!(lookup_shard(&ambig_raw, fmt, &q_ambig).unwrap(), ShardLookup::Ambiguous(exp_ambig));

            // Multi-OID candidates for the same b31 digest are NEVER artificially truncated at 8:
            let multi: Vec<IndexRow> = (1u8..=12).map(|i| IndexRow { digest: d1, oid: mk_oid(fmt, i) }).collect();
            let multi_raw = encode_shard(fmt, 0xab, &multi).unwrap();
            let q_exact = IndexQuery::parse(&to_crockford_32(&d1)).unwrap();
            match lookup_shard(&multi_raw, fmt, &q_exact).unwrap() {
                ShardLookup::Found { digest, oids } => {
                    assert_eq!(digest, d1);
                    assert_eq!(oids.len(), 12);
                }
                other => panic!("expected all 12 candidates, got {other:?}"),
            }

            let good_tree = format!("100644 blob {}\tab\0", o1.to_hex());
            let parsed = parse_index_tree(good_tree.as_bytes(), fmt).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed.get(&0xab), Some(&o1));
            // GBIX v3 removed the phantom extension point: non-<00..ff> entries are rejected cleanly.
            let mut ext_tree = Vec::new();
            ext_tree.extend_from_slice(format!("100644 blob {}\tab\0", o1.to_hex()).as_bytes());
            ext_tree.extend_from_slice(format!("100644 blob {}\text-", o2.to_hex()).as_bytes());
            ext_tree.push(0xff);
            assert!(parse_index_tree(&ext_tree, fmt).is_err());
            let dup_tree = format!("100644 blob {}\tab\0100644 blob {}\tab\0", o1.to_hex(), o2.to_hex());
            assert!(parse_index_tree(dup_tree.as_bytes(), fmt).is_err());
            let bad_mode = format!("100755 blob {}\tab\0", o1.to_hex());
            assert!(parse_index_tree(bad_mode.as_bytes(), fmt).is_err());
        }
    }

    #[test]
    fn index_v3_rejects_corrupt_empty_unsorted_and_mismatched_headers() {
        let d1 = mk_dig(0x42, 0x01, 0x00);
        let d2 = mk_dig(0x42, 0x02, 0x00);
        let o1 = mk_oid(ObjectFormat::Sha1, 0xaa);
        let o2 = mk_oid(ObjectFormat::Sha1, 0xbb);
        assert!(encode_shard(ObjectFormat::Sha1, 0x42, &[]).is_err());
        let good = encode_shard(ObjectFormat::Sha1, 0x42, &[IndexRow { digest: d1, oid: o1 }, IndexRow { digest: d2, oid: o2 }]).unwrap();
        let q = IndexQuery::parse(&to_crockford_32(&d1)).unwrap();

        assert!(lookup_shard(&good[..HEADER_LEN], ObjectFormat::Sha1, &q).is_err());
        for (idx, val) in [(0, b'X'), (4, 2), (4, 4), (5, 2), (6, 32), (7, 0x43)] {
            let mut bad = good.clone();
            bad[idx] = val;
            assert!(lookup_shard(&bad, ObjectFormat::Sha1, &q).is_err());
        }
        assert!(lookup_shard(&good, ObjectFormat::Sha256, &q).is_err());
        assert!(lookup_shard(&good[..good.len() - 1], ObjectFormat::Sha1, &q).is_err());

        let mut unsorted = good.clone();
        let stride = row_len(ObjectFormat::Sha1);
        let r0 = unsorted[HEADER_LEN..HEADER_LEN + stride].to_vec();
        let r1 = unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].to_vec();
        unsorted[HEADER_LEN..HEADER_LEN + stride].copy_from_slice(&r1);
        unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].copy_from_slice(&r0);
        assert!(lookup_shard(&unsorted, ObjectFormat::Sha1, &q).is_err());
    }

    #[test]
    fn crockford_query_parsing_and_ref_predicates() {
        assert!(IndexQuery::parse("0123456").is_err());
        assert!(IndexQuery::parse("01234567").is_ok());
        assert!(IndexQuery::parse("b3:01234567").is_ok());
        assert!(IndexQuery::parse("b31:01234567").is_err());
        assert!(IndexQuery::parse("01234567i").is_err());
        assert!(IndexQuery::parse("01234567l").is_err());
        assert!(IndexQuery::parse("01234567o").is_err());
        assert!(IndexQuery::parse("01234567u").is_err());
        assert!(IndexQuery::parse("01234567ABCD").is_err());
        assert!(is_index_ref("refs/bolt/index"));
        assert!(!is_index_ref("refs/remotes/origin/bolt/index"));
        assert!(!is_index_ref("refs/heads/main"));
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\Users\runner\repo.git".to_owned()), r"C:\Users\runner\repo.git");
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\UNC\srv\share\repo.git".to_owned()), r"\\srv\share\repo.git");
    }
}
