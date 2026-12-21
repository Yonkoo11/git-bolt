//! Single-file append-only write-ahead log (`wal.nb`) for 256-way sharded local Notebooks.
//!
//! Appending new observations into one sequential BLAKE3-authenticated frame cuts per-commit
//! durability from `2 * touched_shards + 2` `fsync()` barriers down to **one single `fdatasync`**
//! (`sync_data()`) — a major win on spinning HDDs and WSL2 VHDX mounts — while preserving exact
//! crash safety. Once `wal.nb` reaches `WAL_COMPACT_RECORDS` (or on `git bolt notebook compact`),
//! dirty `<00..ff>.nb` shards are durably written and renamed *before* `wal.nb` is unlinked, so a
//! crash at any point leaves 100% of observations intact and idempotent.

use super::{LEGACY_COMMIT_KIND_BYTE, Notebook, SHA1_ROW_LEN, SHA256_ROW_LEN, Salvaged, byte_to_kind, kind_to_byte};
use crate::canonical::{B3Digest, hash_with_context_key};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{atomic_write_new_file, ensure_private_dir, parent_or_dot, private_open_options, read_regular_bytes_opt, refuse_symlink, sync_dir};
use crate::git::{GitOid, ObjKind, ObjectFormat};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

pub(super) const WAL_FILE: &str = "wal.nb";
pub(super) const WAL_COMPACT_RECORDS: usize = 4096;

pub(super) const WAL_FRAME_MAGIC: &[u8; 4] = b"GBWF";
pub(super) const WAL_FRAME_VERSION: u8 = 2;
pub(super) const RETIRED_WAL_FRAME_VERSION_V1: u8 = 1;
const WAL_FRAME_HEADER_LEN: usize = 16; // magic(4) || ver(1) || flags(3) || n1(4) || n256(4)
const WAL_FRAME_TAG_LEN: usize = 32;
const WAL_FRAME_CTX: &str = "git-bolt notebook wal frame v2 b31";
const RETIRED_WAL_FRAME_CTX_V1: &str = "git-bolt notebook wal frame v1";

/// Encode one self-framing, BLAKE3-authenticated WAL batch frame.
pub(super) fn encode_frame(entries: &[(ObjKind, GitOid, B3Digest)], legacy_commits: &BTreeSet<GitOid>) -> Result<Vec<u8>, String> {
    let mut sha1_rows: Vec<([u8; 20], u8, B3Digest)> = Vec::new();
    let mut sha256_rows: Vec<([u8; 32], u8, B3Digest)> = Vec::new();
    for &(kind, oid, b3) in entries {
        let kb = if kind == ObjKind::Commit && legacy_commits.contains(&oid) {
            LEGACY_COMMIT_KIND_BYTE
        } else {
            kind_to_byte(kind).ok_or_else(|| "notebook WAL does not support tag entries".to_owned())?
        };
        match oid {
            GitOid::Sha1(b) => sha1_rows.push((b, kb, b3)),
            GitOid::Sha256(b) => sha256_rows.push((b, kb, b3)),
        }
    }
    let n1 = u32::try_from(sha1_rows.len()).map_err(|_| "WAL SHA-1 row count overflow".to_owned())?;
    let n256 = u32::try_from(sha256_rows.len()).map_err(|_| "WAL SHA-256 row count overflow".to_owned())?;
    let body_len = WAL_FRAME_HEADER_LEN + sha1_rows.len() * SHA1_ROW_LEN + sha256_rows.len() * SHA256_ROW_LEN;
    let mut out = Vec::with_capacity(body_len + WAL_FRAME_TAG_LEN);
    out.extend_from_slice(WAL_FRAME_MAGIC);
    out.push(WAL_FRAME_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&n1.to_le_bytes());
    out.extend_from_slice(&n256.to_le_bytes());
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
    let tag = hash_with_context_key(WAL_FRAME_CTX, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

struct ParsedFrame<'a> {
    sha1_slice: &'a [u8],
    sha256_slice: &'a [u8],
    next_offset: usize,
}

fn parse_one_frame(raw: &[u8], offset: usize, frame_no: usize) -> Result<ParsedFrame<'_>, BoltError> {
    parse_one_frame_with(raw, offset, frame_no, WAL_FRAME_VERSION, WAL_FRAME_CTX)
}

fn parse_one_frame_with<'a>(raw: &'a [u8], offset: usize, frame_no: usize, expected_ver: u8, ctx: &str) -> Result<ParsedFrame<'a>, BoltError> {
    let rem = &raw[offset..];
    if rem.len() < WAL_FRAME_HEADER_LEN + WAL_FRAME_TAG_LEN {
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: truncated frame header ({} bytes remaining)", rem.len())));
    }
    if &rem[0..4] != WAL_FRAME_MAGIC {
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: invalid frame magic")));
    }
    if rem[4] != expected_ver {
        if rem[4] == RETIRED_WAL_FRAME_VERSION_V1 && expected_ver == WAL_FRAME_VERSION {
            return Err(BoltError::own_files(format!(
                "WAL frame {frame_no}: retired GBWF v1 WAL (pre-b31); run `git bolt migrate` to migrate to notebook/b31/"
            )));
        }
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: unsupported WAL version {} (expected {expected_ver})", rem[4])));
    }
    if rem[5] != 0 || rem[6] != 0 || rem[7] != 0 {
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: non-zero reserved flags")));
    }
    let n1 = usize::try_from(u32::from_le_bytes(rem[8..12].try_into().unwrap())).map_err(|_| BoltError::own_files("WAL sha1 count overflow"))?;
    let n256 = usize::try_from(u32::from_le_bytes(rem[12..16].try_into().unwrap())).map_err(|_| BoltError::own_files("WAL sha256 count overflow"))?;
    let bytes1 = n1.checked_mul(SHA1_ROW_LEN).ok_or_else(|| BoltError::own_files("WAL sha1 size overflow"))?;
    let bytes256 = n256.checked_mul(SHA256_ROW_LEN).ok_or_else(|| BoltError::own_files("WAL sha256 size overflow"))?;
    let payload_end =
        WAL_FRAME_HEADER_LEN.checked_add(bytes1).and_then(|v| v.checked_add(bytes256)).ok_or_else(|| BoltError::own_files("WAL frame size overflow"))?;
    let frame_len = payload_end.checked_add(WAL_FRAME_TAG_LEN).ok_or_else(|| BoltError::own_files("WAL frame size overflow"))?;
    if rem.len() < frame_len {
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: truncated frame body (expected {frame_len} bytes, found {})", rem.len())));
    }
    let expected_tag = hash_with_context_key(ctx, &rem[..payload_end]);
    if expected_tag.as_slice() != &rem[payload_end..frame_len] {
        return Err(BoltError::own_files(format!("WAL frame {frame_no}: BLAKE3 frame checksum mismatch")));
    }
    let sha1_slice = &rem[WAL_FRAME_HEADER_LEN..WAL_FRAME_HEADER_LEN + bytes1];
    let sha256_slice = &rem[WAL_FRAME_HEADER_LEN + bytes1..payload_end];
    Ok(ParsedFrame { sha1_slice, sha256_slice, next_offset: offset + frame_len })
}

/// Strictly parse every `GBWF` frame in `raw` into a deduplicated `Notebook`.
/// Fails closed on empty files, truncated or checksum-mismatched frames (`OwnFiles`, exit 3),
/// and conflicting records for the same Git OID (`TwoRecords`, exit 2).
pub(super) fn parse_wal(raw: &[u8]) -> Result<Notebook, BoltError> {
    parse_wal_with(raw, WAL_FRAME_VERSION, WAL_FRAME_CTX)
}

/// Strictly parse a retired `GBWF` v1 WAL (pre-`b31`) read-only for `git bolt migrate`.
pub(super) fn parse_wal_v1(raw: &[u8]) -> Result<Notebook, BoltError> {
    parse_wal_with(raw, RETIRED_WAL_FRAME_VERSION_V1, RETIRED_WAL_FRAME_CTX_V1)
}

fn parse_wal_with(raw: &[u8], expected_ver: u8, ctx: &str) -> Result<Notebook, BoltError> {
    if raw.is_empty() {
        return Err(BoltError::own_files("empty WAL file"));
    }
    let mut nb = Notebook::default();
    let mut offset = 0usize;
    let mut frame_no = 0usize;
    let mut rec_pos = 0usize;
    while offset < raw.len() {
        frame_no += 1;
        let frame = parse_one_frame_with(raw, offset, frame_no, expected_ver, ctx)?;
        for chunk in frame.sha1_slice.chunks_exact(SHA1_ROW_LEN) {
            rec_pos += 1;
            let oid = GitOid::Sha1(chunk[..20].try_into().unwrap());
            let raw_kind = chunk[20];
            let kind = byte_to_kind(raw_kind).ok_or_else(|| BoltError::own_files(format!("WAL record {rec_pos}: invalid object kind byte {raw_kind}")))?;
            let b3: B3Digest = chunk[21..53].try_into().unwrap();
            ingest_wal_record(&mut nb, rec_pos, oid, kind, raw_kind == LEGACY_COMMIT_KIND_BYTE, b3)?;
        }
        for chunk in frame.sha256_slice.chunks_exact(SHA256_ROW_LEN) {
            rec_pos += 1;
            let oid = GitOid::Sha256(chunk[..32].try_into().unwrap());
            let raw_kind = chunk[32];
            let kind = byte_to_kind(raw_kind).ok_or_else(|| BoltError::own_files(format!("WAL record {rec_pos}: invalid object kind byte {raw_kind}")))?;
            let b3: B3Digest = chunk[33..65].try_into().unwrap();
            ingest_wal_record(&mut nb, rec_pos, oid, kind, raw_kind == LEGACY_COMMIT_KIND_BYTE, b3)?;
        }
        offset = frame.next_offset;
    }
    Ok(nb)
}

fn ingest_wal_record(nb: &mut Notebook, pos: usize, oid: GitOid, kind: ObjKind, is_legacy: bool, b3: B3Digest) -> Result<(), BoltError> {
    if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
        let prev_legacy = prev_kind == ObjKind::Commit && nb.legacy_h1_commits.contains(&oid);
        if prev_kind == kind && prev_b3 == b3 {
            if !is_legacy {
                nb.legacy_h1_commits.remove(&oid);
            }
            return Ok(());
        }
        // Symmetric canonical-over-legacy promotion matching `Notebook::overlay_from`.
        if prev_legacy && !is_legacy && kind == ObjKind::Commit {
            nb.entries.insert(oid, (kind, b3));
            nb.legacy_h1_commits.remove(&oid);
            return Ok(());
        }
        if !prev_legacy && is_legacy && prev_kind == ObjKind::Commit {
            return Ok(());
        }
        return Err(BoltError::two_records(nb.two_records(pos, kind, oid, b3)));
    }
    nb.entries.insert(oid, (kind, b3));
    if is_legacy && kind == ObjKind::Commit {
        nb.legacy_h1_commits.insert(oid);
    }
    Ok(())
}

/// Load `<notebook_dir>/wal.nb` if present; returns `Ok(None)` when `wal.nb` does not exist.
/// Lock-free readers may occasionally race a concurrent multi-page `write(2)` extending `wal.nb`;
/// on a parse `OwnFiles` error only, retry briefly over a bounded 100 ms schedule before
/// declaring on-disk corruption (zero lockfile creation, 100% safe on read-only mounts).
pub(super) fn load_wal_opt(dir: &Path) -> Result<Option<Notebook>, BoltError> {
    let wal_path = dir.join(WAL_FILE);
    for delay_ms in [5u64, 15, 30, 50, 0] {
        let Some(raw) = read_regular_bytes_opt(&wal_path, "notebook WAL").map_err(BoltError::own_files)? else {
            return Ok(None);
        };
        match parse_wal(&raw) {
            Ok(nb) => return Ok(Some(nb)),
            Err(e) if e.kind() == FailureKind::OwnFiles && delay_ms > 0 => {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(e) => return Err(e.prefix(format_args!("notebook {}", wal_path.display()))),
        }
    }
    unreachable!("final loop iteration has delay_ms == 0")
}

/// Append one authenticated `GBWF` batch frame to `<notebook_dir>/wal.nb` with a single `fdatasync`
/// (`sync_data()`). When `wal.nb` does not yet exist, creates it atomically via temp file + fsync +
/// rename + dir fsync so a 0-byte or unsynced-name WAL can never be materialized on crash.
pub(super) fn append_frame(wal_path: &Path, entries: &[(ObjKind, GitOid, B3Digest)]) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    refuse_symlink(wal_path)?;
    let parent = parent_or_dot(wal_path);
    ensure_private_dir(parent)?;
    let frame = encode_frame(entries, &BTreeSet::new())?;
    let meta = match fs::symlink_metadata(wal_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return atomic_write_new_file(wal_path, true, |w| w.write_all(&frame).map_err(|e| format!("write notebook WAL {}: {e}", wal_path.display())));
        }
        Err(e) => return Err(format!("stat notebook WAL {}: {e}", wal_path.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to write symlinked notebook WAL {}", wal_path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("refusing to write non-regular notebook WAL {}", wal_path.display()));
    }
    // Open read+write (NOT append-only) so `set_len(pre_len)` rollback works on Windows too,
    // and verify (dev, ino) matches `meta` on Unix to close symlink-swap TOCTOU windows.
    let mut opts = private_open_options(true);
    opts.read(true);
    let mut file = opts.open(wal_path).map_err(|e| format!("open notebook WAL {}: {e}", wal_path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("fstat notebook WAL {}: {e}", wal_path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("refusing to write non-regular notebook WAL {}", wal_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(format!("refusing to write swapped notebook WAL {}", wal_path.display()));
        }
    }
    let pre_len = file.seek(SeekFrom::End(0)).map_err(|e| format!("seek notebook WAL {}: {e}", wal_path.display()))?;
    if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
        let rb = file.set_len(pre_len).and_then(|()| file.sync_data());
        return match rb {
            Ok(()) => Err(format!("write/sync notebook WAL {}: {e}", wal_path.display())),
            Err(rb_err) => Err(format!("write/sync notebook WAL {}: {e} (rollback truncate also failed: {rb_err})", wal_path.display())),
        };
    }
    Ok(())
}

/// Check at aligned frame boundaries whether `raw` starts or reaches an unsupported future WAL
/// version (`> WAL_FRAME_VERSION`) or non-zero reserved v1 flags so an older binary never
/// destructively rewrites future WAL data. Advances across structurally framed v1 records even
/// if their checksum/payload is damaged, without byte-scanning inside arbitrary payload bytes.
pub(super) fn has_unsupported_future_frame(raw: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos + 8 <= raw.len() {
        if &raw[pos..pos + 4] != WAL_FRAME_MAGIC {
            return None;
        }
        let ver = raw[pos + 4];
        if ver == RETIRED_WAL_FRAME_VERSION_V1 {
            return Some("retired GBWF v1 WAL (pre-b31); run `git bolt migrate` to migrate to notebook/b31/".to_owned());
        }
        if ver != WAL_FRAME_VERSION {
            return Some(format!("unsupported WAL version {ver}; refusing to rewrite"));
        }
        if raw[pos + 5] != 0 || raw[pos + 6] != 0 || raw[pos + 7] != 0 {
            return Some("non-zero reserved WAL header flags; refusing to rewrite".to_owned());
        }
        match parse_one_frame(raw, pos, 1) {
            Ok(frame) => pos = frame.next_offset,
            Err(_) if ver == WAL_FRAME_VERSION && pos + WAL_FRAME_HEADER_LEN <= raw.len() => {
                let n1 = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
                let n256 = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().unwrap()) as usize;
                let Some(next) = n1
                    .checked_mul(SHA1_ROW_LEN)
                    .and_then(|b1| n256.checked_mul(SHA256_ROW_LEN).and_then(|b2| b1.checked_add(b2)))
                    .and_then(|body| pos.checked_add(WAL_FRAME_HEADER_LEN)?.checked_add(body)?.checked_add(WAL_FRAME_TAG_LEN))
                else {
                    return None;
                };
                if next > raw.len() || next <= pos {
                    return None;
                }
                pos = next;
            }
            Err(_) => return None,
        }
    }
    None
}

/// Atomically rewrite `wal.nb` with one clean frame (used only by `git bolt doctor --repair`).
pub(super) fn rewrite_wal(wal_path: &Path, nb: &Notebook) -> Result<(), String> {
    if nb.is_empty() {
        match fs::remove_file(wal_path) {
            Ok(()) => {
                sync_dir(parent_or_dot(wal_path)).map_err(|e| format!("sync dir after removing empty WAL: {e}"))?;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("remove empty notebook WAL {}: {e}", wal_path.display())),
        }
    }
    let entries: Vec<(ObjKind, GitOid, B3Digest)> = nb.iter().collect();
    let frame = encode_frame(&entries, &nb.legacy_h1_commits)?;
    atomic_write_new_file(wal_path, true, |w| w.write_all(&frame).map_err(|e| format!("write WAL: {e}")))
}

/// Salvage all BLAKE3-verified `GBWF` frames from a damaged or conflicting `wal.nb` for
/// `git bolt doctor --repair` (scanning forward past damaged middle frames to recover
/// any later checksum-verified frames, and never guessing a winner on conflicting OIDs).
pub(super) fn salvage_wal(raw: &[u8]) -> Salvaged {
    let mut nb = Notebook::default();
    let mut conflicts: BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>> = BTreeMap::new();
    let mut first_conflict: Option<String> = None;
    let mut dropped = 0usize;
    let mut seen = Vec::new();

    if raw.is_empty() {
        return Salvaged { kept: nb, dropped: 0, conflicts, first_conflict, cause: "an empty WAL file".into() };
    }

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

    let mut offset = 0usize;
    let mut frame_no = 0usize;
    let mut rec_pos = 0usize;
    let mut saw_corrupt_middle = false;
    let mut saw_corrupt_tail = false;
    while offset < raw.len() {
        frame_no += 1;
        let frame = match parse_one_frame(raw, offset, frame_no) {
            Ok(f) => f,
            Err(_) => {
                dropped += 1;
                // Scan forward for a subsequent BLAKE3-verified `GBWF` frame in case a middle
                // frame was damaged while later frames remain intact.
                let mut next_valid = None;
                let mut probe = offset + 1;
                while probe + WAL_FRAME_HEADER_LEN + WAL_FRAME_TAG_LEN <= raw.len() {
                    if &raw[probe..probe + 4] == WAL_FRAME_MAGIC && parse_one_frame(raw, probe, frame_no + 1).is_ok() {
                        next_valid = Some(probe);
                        break;
                    }
                    probe += 1;
                }
                if let Some(found) = next_valid {
                    saw_corrupt_middle = true;
                    offset = found;
                    continue;
                }
                saw_corrupt_tail = true;
                break;
            }
        };
        for chunk in frame.sha1_slice.chunks_exact(SHA1_ROW_LEN) {
            rec_pos += 1;
            let oid = GitOid::Sha1(chunk[..20].try_into().unwrap());
            let raw_kind = chunk[20];
            if let Some(kind) = byte_to_kind(raw_kind) {
                let b3: B3Digest = chunk[21..53].try_into().unwrap();
                ingest(oid, kind, raw_kind == LEGACY_COMMIT_KIND_BYTE, b3, rec_pos);
            } else {
                dropped += 1;
                seen.push("invalid WAL record kind byte");
            }
        }
        for chunk in frame.sha256_slice.chunks_exact(SHA256_ROW_LEN) {
            rec_pos += 1;
            let oid = GitOid::Sha256(chunk[..32].try_into().unwrap());
            let raw_kind = chunk[32];
            if let Some(kind) = byte_to_kind(raw_kind) {
                let b3: B3Digest = chunk[33..65].try_into().unwrap();
                ingest(oid, kind, raw_kind == LEGACY_COMMIT_KIND_BYTE, b3, rec_pos);
            } else {
                dropped += 1;
                seen.push("invalid WAL record kind byte");
            }
        }
        offset = frame.next_offset;
    }

    if saw_corrupt_middle {
        seen.push("corrupted WAL frame (later verified frames preserved)");
    }
    if saw_corrupt_tail {
        seen.push("corrupted or truncated trailing WAL frame");
    }
    if conflicts.len() == 1 {
        seen.push("conflicting records for one Git ID");
    } else if conflicts.len() > 1 {
        seen.push("conflicting records for multiple Git IDs");
    }
    if seen.is_empty() {
        seen.push("damaged WAL file");
    }
    Salvaged { kept: nb, dropped, conflicts, first_conflict, cause: seen.join(", ") }
}

/// Scan `wal.nb` (if present) for canonical H3 commits matching `fmt` with digest in `[lo, hi]`.
pub(super) fn find_commits_in_wal(dir: &Path, fmt: ObjectFormat, lo: [u8; 32], hi: [u8; 32]) -> Result<Vec<(B3Digest, GitOid)>, BoltError> {
    let Some(nb) = load_wal_opt(dir)? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for (&oid, &(kind, dig)) in &nb.entries {
        if kind == ObjKind::Commit && !nb.legacy_h1_commits.contains(&oid) && oid.format() == fmt && dig >= lo && dig <= hi {
            found.push((dig, oid));
        }
    }
    Ok(found)
}
