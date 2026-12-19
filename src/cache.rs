//! Local hook-acceleration Frontier cache (`bolt-frontier/`).
//!
//! One unified disposable local cache lives under `<common_dir>/bolt-frontier/`:
//! link-closed verified commit/tree/blob checkpoints bound to a sealed object-store
//! snapshot plus a Notebook continuity receipt. On shallow clones, commit cuts are
//! disabled and only blob/tree cuts are reused.
//!
//! Explicit audit commands (`check`, `fsck`, `id`, `coverage`, `verify`) never read
//! the cache; `GIT_BOLT_NO_CACHE=1` disables it. All writes are commit-on-success
//! only and fail-safe on I/O errors (corrupt, truncated, or unreadable files are
//! ignored and fall back to raw-byte hashing).

mod catalog;
mod copies;
mod frontier;
pub(crate) use catalog::{Fact, SealedClaim};
pub(crate) use frontier::{Cutoff, Frontier, Mark, witness};

use crate::canonical::{B3Digest, hash_with_context_key};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use crate::hex::is_lower_hex;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub(crate) fn enabled() -> bool {
    env::var("GIT_BOLT_NO_CACHE").as_deref() != Ok("1")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    Notebook,
    Storage,
}

/// Unified local hook cache backed by `Frontier` (full repos allow commit, tree, and
/// blob cuts; shallow clones allow tree and blob cuts only).
pub(crate) struct HookCache(pub(crate) Box<Frontier>);

impl HookCache {
    pub(crate) fn open(repo: &GitRepo, scope: Scope, reuse: bool) -> Option<Self> {
        if !enabled() || (!reuse && scope == Scope::Storage) {
            return None;
        }
        Frontier::open(repo, scope, reuse).map(|f| Self(Box::new(f)))
    }

    pub(crate) fn frontier(&self) -> &Frontier {
        &self.0
    }

    pub(crate) fn frontier_mut(&mut self) -> &mut Frontier {
        &mut self.0
    }

    pub(crate) fn prior(&self) -> Option<Mark> {
        self.0.prior
    }

    pub(crate) fn current(&self) -> bool {
        !self.0.used || self.0.current()
    }

    pub(crate) fn publish(self, receipt: Option<Mark>, facts: impl Iterator<Item = (GitOid, Fact)>, claim_sets: Vec<Vec<SealedClaim>>) {
        let _ = self.0.publish(receipt, facts, claim_sets);
    }
}

/// Regular-file identity fingerprint bound to device, inode, size, and nanosecond timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

/// Convert a Windows `FILETIME` (100-nanosecond ticks since 1601-01-01 UTC)
/// into Unix epoch `(seconds, nanoseconds)` with Euclidean division so
/// `0 <= nsec < 1_000_000_000` even for pre-1970 timestamps.
#[cfg(any(windows, test))]
fn windows_filetime_to_unix(ticks_100ns: u64) -> Option<(i64, i64)> {
    const WINDOWS_TO_UNIX_EPOCH_TICKS: i128 = 116_444_736_000_000_000;
    const TICKS_PER_SEC: i128 = 10_000_000;
    let diff = i128::from(ticks_100ns) - WINDOWS_TO_UNIX_EPOCH_TICKS;
    let sec = i64::try_from(diff.div_euclid(TICKS_PER_SEC)).ok()?;
    let nsec = i64::try_from(diff.rem_euclid(TICKS_PER_SEC) * 100).ok()?;
    Some((sec, nsec))
}

impl FileFingerprint {
    fn from_regular_file(path: &Path) -> Option<Self> {
        Self::from_metadata(&fs::symlink_metadata(path).ok()?)
    }

    fn stable_before(self, cutoff: (i64, i64)) -> bool {
        #[cfg(unix)]
        {
            (self.ctime_sec, self.ctime_nsec) < cutoff && (self.mtime_sec, self.mtime_nsec) < cutoff
        }
        #[cfg(windows)]
        {
            // NTFS FILETIME ticks can lag wall-clock seconds by ~15.6 ms; require a
            // conservative 2-second margin so any recent/same-tick write is always
            // byte-witnessed while older untouched files avoid repeated full re-hashing.
            let safe = (cutoff.0.saturating_sub(2), cutoff.1);
            (self.ctime_sec, self.ctime_nsec) < safe && (self.mtime_sec, self.mtime_nsec) < safe
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cutoff;
            false
        }
    }

    #[cfg(unix)]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        if !meta.file_type().is_file() {
            return None;
        }
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }

    #[cfg(windows)]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::windows::fs::MetadataExt;
        if !meta.file_type().is_file() {
            return None;
        }
        let (mtime_sec, mtime_nsec) = windows_filetime_to_unix(meta.last_write_time())?;
        let (ctime_sec, ctime_nsec) = windows_filetime_to_unix(meta.creation_time())?;
        Some(Self {
            // High bit separates Windows attribute-tagged fingerprints from Unix `(dev, ino)`
            // entries so a repository shared across WSL and native Windows can never false-hit.
            dev: (1u64 << 63) | u64::from(meta.file_attributes()),
            ino: 0,
            size: meta.file_size(),
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn from_metadata(_meta: &fs::Metadata) -> Option<Self> {
        None
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.dev.to_le_bytes());
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.mtime_sec.to_le_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.ctime_sec.to_le_bytes());
        out.extend_from_slice(&self.ctime_nsec.to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self { dev: r.u64()?, ino: r.u64()?, size: r.u64()?, mtime_sec: r.i64()?, mtime_nsec: r.i64()?, ctime_sec: r.i64()?, ctime_nsec: r.i64()? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackIdentity {
    hash: GitOid,
    pack_fp: FileFingerprint,
    idx_fp: FileFingerprint,
}

impl PackIdentity {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.hash.as_bytes());
        self.pack_fp.encode(out);
        self.idx_fp.encode(out);
    }

    fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        Some(Self { hash: r.oid(fmt)?, pack_fp: FileFingerprint::decode(r)?, idx_fp: FileFingerprint::decode(r)? })
    }
}

#[derive(Debug)]
enum PackOids {
    Sha1(Vec<[u8; 20]>),
    Sha256(Vec<[u8; 32]>),
}

impl PackOids {
    fn len(&self) -> usize {
        match self {
            Self::Sha1(v) => v.len(),
            Self::Sha256(v) => v.len(),
        }
    }

    fn iter(&self) -> impl Iterator<Item = GitOid> + '_ {
        let (sha1, sha256): (&[[u8; 20]], &[[u8; 32]]) = match self {
            Self::Sha1(v) => (v, &[]),
            Self::Sha256(v) => (&[], v),
        };
        sha1.iter().copied().map(GitOid::Sha1).chain(sha256.iter().copied().map(GitOid::Sha256))
    }
}

fn parse_sorted_oids<const N: usize>(fanout: &[u32; 256], oid_slice: &[u8]) -> Option<Vec<[u8; N]>> {
    let (chunks, rem) = oid_slice.as_chunks::<N>();
    if !rem.is_empty() || !chunks.is_sorted_by(|a, b| a < b) {
        return None;
    }
    let mut start = 0usize;
    for (b, &end_u32) in (0u8..=255).zip(fanout) {
        let end = usize::try_from(end_u32).ok()?;
        if end > start && (chunks[start][0] != b || chunks[end - 1][0] != b) {
            return None;
        }
        start = end;
    }
    Some(chunks.to_vec())
}

fn bucket_contains<const N: usize>(fanout: &[u32; 256], oids: &[[u8; N]], target: &[u8; N]) -> bool {
    let b = usize::from(target[0]);
    let lo = if b == 0 { 0 } else { usize::try_from(fanout[b - 1]).unwrap_or(0) };
    let hi = usize::try_from(fanout[b]).unwrap_or(0);
    oids.get(lo..hi).is_some_and(|bucket| bucket.binary_search(target).is_ok())
}

#[derive(Debug)]
struct PackInfo {
    id: PackIdentity,
    fanout: [u32; 256],
    oids: PackOids,
}

impl PackInfo {
    fn object_count(&self) -> usize {
        self.oids.len()
    }

    fn contains(&self, oid: &GitOid) -> bool {
        match (&self.oids, oid) {
            (PackOids::Sha1(v), GitOid::Sha1(t)) => bucket_contains(&self.fanout, v, t),
            (PackOids::Sha256(v), GitOid::Sha256(t)) => bucket_contains(&self.fanout, v, t),
            _ => false,
        }
    }

    /// Strictly parse a Git pack `.idx` v2 file (SHA-1 or SHA-256) reading only the
    /// 1,032-byte header, the sorted OID table, and the trailing pack checksum (skipping
    /// CRC32 and offset tables to cut disk I/O and halve peak RAM on huge monorepos).
    fn parse_v2(id: PackIdentity, idx_path: &Path) -> Option<Self> {
        let format = id.hash.format();
        let oid_len = format.oid_len();
        let trailer_len = oid_len * 2;
        let base_min_len = 1032u64 + trailer_len as u64;
        let len = id.idx_fp.size;
        if len < base_min_len {
            return None;
        }
        let mut file = File::open(idx_path).ok()?;
        let live_len = file.metadata().ok()?.len();
        if live_len != len {
            return None;
        }
        let mut hdr = [0u8; 1032];
        file.read_exact(&mut hdr).ok()?;
        if &hdr[0..4] != b"\xfftOc" || u32::from_be_bytes(hdr[4..8].try_into().ok()?) != 2 {
            return None;
        }
        let mut fanout = [0u32; 256];
        for (slot, be) in fanout.iter_mut().zip(hdr[8..1032].as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*be);
        }
        if !fanout.is_sorted() {
            return None;
        }
        let n = usize::try_from(fanout[255]).ok()?;
        let oid_bytes_len = n.checked_mul(oid_len)?;
        let min_len = base_min_len.checked_add((n as u64).checked_mul((oid_len + 8) as u64)?)?;
        if len < min_len || !(len - min_len).is_multiple_of(8) {
            return None;
        }
        let mut oid_buf = vec![0u8; oid_bytes_len];
        file.read_exact(&mut oid_buf).ok()?;
        let mut trailer = [0u8; 64];
        file.seek(SeekFrom::Start(len - trailer_len as u64)).ok()?;
        file.read_exact(&mut trailer[..trailer_len]).ok()?;
        // Trailing `2 * oid_len` bytes: pack checksum + idx checksum.
        if &trailer[..oid_len] != id.hash.as_bytes() {
            return None;
        }
        // Global strict ascending order + matching first bytes at both ends of every non-empty
        // bucket proves every bucket is sorted, duplicate-free, and homogeneous in its first byte.
        let oids = match format {
            ObjectFormat::Sha1 => PackOids::Sha1(parse_sorted_oids::<20>(&fanout, &oid_buf)?),
            ObjectFormat::Sha256 => PackOids::Sha256(parse_sorted_oids::<32>(&fanout, &oid_buf)?),
        };
        Some(Self { id, fanout, oids })
    }
}

/// Object-store disjointness checker used when sealing pack/loose snapshots.
struct ObjectIndex;

/// True iff `path` exists (or stat fails with anything other than `NotFound`) and either
/// is not a regular file, cannot be read, or contains any non-empty non-comment (`#`) line.
fn has_active_lines(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(m) if !m.file_type().is_file() => return true,
        Ok(_) => {}
    }
    match fs::read_to_string(path) {
        Ok(text) => text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }),
        Err(_) => true,
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn parse_pack_stem(name: &str, suffix: &str, format: ObjectFormat) -> Option<GitOid> {
    let stem = name.strip_prefix("pack-")?.strip_suffix(suffix)?;
    GitOid::from_hex(stem, format).ok()
}

/// Classify a loose-object directory or filename of exact expected hex length:
/// - `Some(true)`: canonical lowercase hex
/// - `Some(false)`: unrelated name (skip)
/// - `None`: non-canonical uppercase/mixed hex that can shadow lowercase objects on APFS/NTFS (fail closed)
fn canonical_hex_name(s: &str, expected_len: usize) -> Option<bool> {
    if s.len() != expected_len {
        return Some(false);
    }
    if is_lower_hex(s) {
        Some(true)
    } else if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        None
    } else {
        Some(false)
    }
}

#[derive(Clone, Copy)]
struct LooseBudget {
    scan: usize,
    retain: usize,
}

impl LooseBudget {
    fn unbounded() -> Self {
        Self { scan: usize::MAX, retain: usize::MAX }
    }
}

fn loose_path(common: &Path, oid: &GitOid) -> PathBuf {
    let hex = oid.to_hex();
    common.join("objects").join(&hex[..2]).join(&hex[2..])
}

// Only listed files can supply new facts. An unchanged frontier usually
// needs no pack index reads; an oversized loose set needs a disjointness check.
#[derive(PartialEq, Eq)]
struct StoreFiles {
    packs: Vec<PackIdentity>,
    loose: HashMap<GitOid, FileFingerprint>,
}

fn index_path(common_dir: &Path, id: &PackIdentity) -> PathBuf {
    common_dir.join("objects/pack").join(format!("pack-{}.idx", id.hash.to_hex()))
}

impl StoreFiles {
    fn scan(common_dir: &Path, format: ObjectFormat, budget: LooseBudget) -> Option<Self> {
        const STORE_REDIRECT_VARS: [&str; 4] = ["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE"];
        if !enabled() || STORE_REDIRECT_VARS.iter().any(|k| env::var_os(k).is_some_and(|v| !v.is_empty())) {
            return None;
        }
        let objects_dir = common_dir.join("objects");
        if !is_real_dir(&objects_dir)
            || has_active_lines(&objects_dir.join("info").join("alternates"))
            || has_active_lines(&common_dir.join("info").join("grafts"))
        {
            return None;
        }

        // 1. Scan `objects/pack/`: every `.pack` and `.idx` must pair 1-to-1 and parse as v2.
        let mut pack_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let mut idx_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let pack_dir = objects_dir.join("pack");
        if pack_dir.try_exists().ok()? {
            if !is_real_dir(&pack_dir) {
                return None;
            }
            for entry in fs::read_dir(&pack_dir).ok()? {
                let entry = entry.ok()?;
                let fname = entry.file_name();
                let name = fname.to_str()?;
                if name.ends_with(".pack") {
                    pack_paths.insert(parse_pack_stem(name, ".pack", format)?, entry.path());
                } else if name.ends_with(".idx") {
                    idx_paths.insert(parse_pack_stem(name, ".idx", format)?, entry.path());
                }
            }
        }
        if pack_paths.len() != idx_paths.len() {
            return None;
        }
        let mut packs = Vec::with_capacity(pack_paths.len());
        for (hash, pack_path) in pack_paths {
            let idx_path = idx_paths.get(&hash)?;
            let id = PackIdentity { hash, pack_fp: FileFingerprint::from_regular_file(&pack_path)?, idx_fp: FileFingerprint::from_regular_file(idx_path)? };
            packs.push(id);
        }
        packs.sort_unstable_by_key(|p| p.hash);

        // 2. Scan loose fanout directories `objects/[0-9a-f]{2}/[0-9a-f]{38|62}`.
        let hex_len = format.hex_len();
        let loose_rest_len = hex_len - 2;
        let mut names = Vec::new();
        let mut hex_buf = [0u8; 64];
        for dir_ent in fs::read_dir(&objects_dir).ok()? {
            let dir_ent = dir_ent.ok()?;
            let dname = dir_ent.file_name();
            let Some(dstr) = dname.to_str() else {
                continue;
            };
            if !canonical_hex_name(dstr, 2)? {
                continue;
            }
            let dpath = dir_ent.path();
            if !is_real_dir(&dpath) {
                return None;
            }
            hex_buf[..2].copy_from_slice(dstr.as_bytes());
            for file_ent in fs::read_dir(&dpath).ok()? {
                let file_ent = file_ent.ok()?;
                let fname = file_ent.file_name();
                let fstr = fname.to_str()?;
                if fstr.starts_with("tmp_obj_") || !canonical_hex_name(fstr, loose_rest_len)? {
                    continue;
                }
                if names.len() >= budget.scan {
                    return None;
                }
                hex_buf[2..hex_len].copy_from_slice(fstr.as_bytes());
                let full_hex = std::str::from_utf8(&hex_buf[..hex_len]).ok()?;
                let oid = GitOid::from_hex(full_hex, format).ok()?;
                names.push(oid);
            }
        }
        let mut files = Self { packs, loose: HashMap::new() };
        if names.len() > budget.retain {
            // No loose fact can be read or published in this view: the seal
            // has no loose entries. Still rule out every loose shadow, on
            // each scan (including acceptance and publication).
            let index = files.validated_packs(common_dir)?;
            if index.is_empty() || !ObjectIndex::check_locations(&index, names.iter(), |_, _, _| false) {
                return None;
            }
        } else {
            files.loose.reserve(names.len());
            for oid in names {
                let fp = FileFingerprint::from_regular_file(&loose_path(common_dir, &oid))?;
                files.loose.insert(oid, fp);
            }
        }
        Some(files)
    }

    fn validated_packs(&self, common_dir: &Path) -> Option<Vec<PackInfo>> {
        let mut packs = self.packs.iter().map(|id| PackInfo::parse_v2(*id, &index_path(common_dir, id))).collect::<Option<Vec<_>>>()?;
        // Check the smaller pack against the larger when looking for overlap.
        packs.sort_unstable_by_key(|p| (p.object_count(), p.id.hash));
        Some(packs)
    }
}

impl ObjectIndex {
    fn check_disjoint(packs: &[PackInfo], loose: &HashMap<GitOid, FileFingerprint>) -> bool {
        Self::check_locations(packs, loose.keys(), |_, _, _| false)
    }

    /// Loose names must be unique. Every repeated packed name must be accounted for by `repeat`.
    /// Orders packs ascending by object count so we always probe smaller packs into larger packs.
    fn check_locations<'a>(packs: &[PackInfo], mut loose: impl Iterator<Item = &'a GitOid>, mut repeat: impl FnMut(GitOid, GitOid, GitOid) -> bool) -> bool {
        let mut order: Vec<usize> = (0..packs.len()).collect();
        order.sort_unstable_by_key(|&i| packs[i].object_count());
        let loose_ok = loose.all(|oid| packs.iter().all(|p| !p.contains(oid)));
        if !loose_ok {
            return false;
        }
        for (pos, &i) in order.iter().enumerate() {
            let pi = &packs[i];
            let rest = &order[pos + 1..];
            if rest.is_empty() {
                continue;
            }
            for oid in pi.oids.iter() {
                for &j in rest {
                    let pj = &packs[j];
                    if pj.contains(&oid) && !repeat(pi.id.hash, pj.id.hash, oid) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

fn put_u32_count(out: &mut Vec<u8>, n: usize) -> Option<()> {
    out.extend_from_slice(&u32::try_from(n).ok()?.to_le_bytes());
    Some(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.pos.checked_add(N)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        slice.try_into().ok()
    }

    fn oid(&mut self, fmt: ObjectFormat) -> Option<GitOid> {
        match fmt {
            ObjectFormat::Sha1 => self.arr::<20>().map(GitOid::Sha1),
            ObjectFormat::Sha256 => self.arr::<32>().map(GitOid::Sha256),
        }
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.arr()?))
    }

    fn count(&mut self, max: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        (n <= max).then_some(n)
    }

    /// Decode a `u32` count bounded strictly by remaining bytes in the buffer (no arbitrary repo cap!).
    fn count_bounded(&mut self, min_item_bytes: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        let need = n.checked_mul(min_item_bytes)?;
        (need <= self.remaining()).then_some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_objects_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("git-bolt-cache-unit-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("objects/pack")).unwrap();
        p
    }

    fn build_valid_v2_idx(pack_hash: GitOid, oids: &[GitOid]) -> Vec<u8> {
        let mut sorted = oids.to_vec();
        sorted.sort();
        let mut out = Vec::new();
        out.extend_from_slice(b"\xfftOc");
        out.extend_from_slice(&2u32.to_be_bytes());
        let mut count = 0u32;
        for b in 0u8..=255 {
            while (count as usize) < sorted.len() && sorted[count as usize].as_bytes()[0] <= b {
                count += 1;
            }
            out.extend_from_slice(&count.to_be_bytes());
        }
        for o in &sorted {
            out.extend_from_slice(o.as_bytes());
        }
        // CRC32 + 4-byte offsets
        out.resize(out.len() + sorted.len() * 8, 0);
        // Trailing pack checksum + idx checksum
        out.extend_from_slice(pack_hash.as_bytes());
        out.resize(out.len() + pack_hash.format().oid_len(), 0);
        out
    }

    #[test]
    fn windows_filetime_conversion_handles_epoch_subsecond_and_pre_1970() {
        assert_eq!(windows_filetime_to_unix(116_444_736_000_000_000), Some((0, 0)));
        // 2026-12-13T00:00:00.1234567Z -> 1_797_120_000s + 123_456_700ns
        let ticks = 116_444_736_000_000_000u64 + 1_797_120_000u64 * 10_000_000 + 1_234_567;
        assert_eq!(windows_filetime_to_unix(ticks), Some((1_797_120_000, 123_456_700)));
        // 100ns before Unix epoch: sec = -1, nsec = 999_999_900.
        assert_eq!(windows_filetime_to_unix(116_444_735_999_999_999), Some((-1, 999_999_900)));
        // Year 1601 tick 0 and u64::MAX must both convert cleanly without overflow.
        assert_eq!(windows_filetime_to_unix(0), Some((-11_644_473_600, 0)));
        assert!(windows_filetime_to_unix(u64::MAX).is_some());
    }

    #[test]
    fn idx_parser_rejects_malformed_inputs_and_loose_shadow_fails_disjoint_check() {
        let root = temp_objects_dir("idx-strict");
        let pack_hash = GitOid::Sha1([0x11u8; 20]);
        let hex_pack = pack_hash.to_hex();
        let pack_path = root.join(format!("objects/pack/pack-{hex_pack}.pack"));
        let idx_path = root.join(format!("objects/pack/pack-{hex_pack}.idx"));
        let oid_a = GitOid::Sha1([0x02u8; 20]);
        let oid_b = GitOid::Sha1([0xab; 20]);

        let scan_packs = || -> Option<Vec<PackInfo>> { StoreFiles::scan(&root, ObjectFormat::Sha1, LooseBudget::unbounded())?.validated_packs(&root) };

        // 1. Unindexed .pack fails closed.
        fs::write(&pack_path, b"PACK").unwrap();
        assert!(scan_packs().is_none(), "pack without .idx must disable cache");

        // 2. Valid v2 .idx parses cleanly and proves disjoint store.
        let valid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_b]);
        fs::write(&idx_path, &valid_idx).unwrap();
        let packs = scan_packs().expect("valid v2 .idx must load");
        assert!(packs[0].contains(&oid_a));
        assert!(packs[0].contains(&oid_b));
        assert!(!packs[0].contains(&GitOid::Sha1([0xffu8; 20])));

        // 3. Loose file at oid_a creates loose+pack duplicate -> fails disjoint check!
        let a_hex = oid_a.to_hex();
        let loose_dir = root.join("objects").join(&a_hex[..2]);
        fs::create_dir_all(&loose_dir).unwrap();
        let packed = || StoreFiles::scan(&root, ObjectFormat::Sha1, LooseBudget { scan: 2, retain: 0 });
        fs::write(loose_dir.join("0".repeat(38)), b"unrelated").unwrap();
        let files = packed().unwrap();
        assert!(files.loose.is_empty());
        assert_eq!(files.packs.len(), 1);
        fs::write(loose_dir.join(&a_hex[2..]), b"shadow").unwrap();
        assert!(packed().is_none(), "a shadow rules out even a packed-only view");
        let all_files = StoreFiles::scan(&root, ObjectFormat::Sha1, LooseBudget::unbounded()).unwrap();
        let all_packs = all_files.validated_packs(&root).unwrap();
        assert!(!ObjectIndex::check_locations(&all_packs, all_files.loose.keys(), |_, _, _| false));
        fs::remove_dir_all(&loose_dir).unwrap();

        // 4. Bad magic, bad version, duplicate OIDs, or mismatched pack checksum ALL fail closed.
        let mut bad_magic = valid_idx.clone();
        bad_magic[0] = 0x00;
        fs::write(&idx_path, &bad_magic).unwrap();
        assert!(scan_packs().is_none());

        let mut bad_ver = valid_idx.clone();
        bad_ver[7] = 3;
        fs::write(&idx_path, &bad_ver).unwrap();
        assert!(scan_packs().is_none());

        let mut bad_cksum = valid_idx.clone();
        let len = bad_cksum.len();
        bad_cksum[len - 40] ^= 0xff;
        fs::write(&idx_path, &bad_cksum).unwrap();
        assert!(scan_packs().is_none());

        let dup_oid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_a]);
        fs::write(&idx_path, &dup_oid_idx).unwrap();
        assert!(scan_packs().is_none(), "duplicate/unsorted OIDs in .idx must fail closed");

        // 5. Restore valid .idx; verify legacy info/grafts disables cache fail-closed.
        fs::write(&idx_path, &valid_idx).unwrap();
        assert!(scan_packs().is_some());
        let grafts = root.join("info/grafts");
        fs::create_dir_all(grafts.parent().unwrap()).unwrap();
        fs::write(&grafts, format!("{}\n", oid_a.to_hex())).unwrap();
        assert!(scan_packs().is_none(), "active legacy info/grafts must disable disk cache");
        fs::remove_file(&grafts).unwrap();

        // 6. Uppercase-hex loose fanout dir disables cache fail-closed (case-insensitive FS shadowing).
        let upper_dir = root.join("objects/AA");
        fs::create_dir_all(&upper_dir).unwrap();
        fs::write(upper_dir.join("bb".repeat(19)), b"shadow").unwrap();
        assert!(scan_packs().is_none(), "uppercase loose hex dir must disable disk cache");
        fs::remove_dir_all(&upper_dir).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
