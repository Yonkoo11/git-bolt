//! The index is a bag of optional memo entries, not a verification engine.
//! Small transactions replace just the bounded hot set in the manifest. Bulk
//! results are immutable sorted runs. Lookups read a root-to-leaf path, not a
//! million-row hash map. Each page is bound to its parent by a BLAKE3 digest.
//! Replacing a file concurrently or dropping an old run can only cause misses.
use super::{B3Digest, GitOid, ObjectFormat, Path, Reader, hash_with_context_key, put_u32_count};
use crate::canonical::{B31Digest, MAX_TREE_DEPTH};
use crate::fsutil::atomic_write_new_file_unsynced;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};

const CONTEXT: &str = "git-bolt frontier page v7 b31";
const FANOUT: usize = 128;
const MAX_OID_BYTES: usize = 32;
const PAGE_LIMIT: usize = 1 + FANOUT * (MAX_OID_BYTES + Fact::MAX_ENCODED_BYTES);
const HOT: usize = 256;
const RUNS: usize = 4;
const MAX_LEVEL: u8 = 5; // 128^6 > 4 trillion records

/// Canonical unresolved `b31` `bolt-links` claim carried by a checkpointed commit's ancestry.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum SealedClaim {
    Commit { id: GitOid, carrier: GitOid, is_gitlink: bool, digest: B31Digest },
    Tree { id: GitOid, carrier: GitOid, gitlinks: BTreeMap<GitOid, B31Digest>, digest: B31Digest },
}

impl SealedClaim {
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Option<()> {
        match self {
            Self::Commit { id, carrier, is_gitlink, digest } => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(carrier.as_bytes());
                out.push(u8::from(*is_gitlink));
                out.extend_from_slice(digest.as_bytes());
            }
            Self::Tree { id, carrier, gitlinks, digest } => {
                out.push(2);
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(carrier.as_bytes());
                put_u32_count(out, gitlinks.len())?;
                for (sub_id, sub_h3) in gitlinks {
                    out.extend_from_slice(sub_id.as_bytes());
                    out.extend_from_slice(sub_h3.as_bytes());
                }
                out.extend_from_slice(digest.as_bytes());
            }
        }
        Some(())
    }

    pub(super) fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        match r.arr::<1>()?[0] {
            1 => {
                let id = r.oid(fmt)?;
                let carrier = r.oid(fmt)?;
                let is_gitlink = match r.arr::<1>()?[0] {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let digest = B31Digest::from_bytes(r.arr()?);
                Some(Self::Commit { id, carrier, is_gitlink, digest })
            }
            2 => {
                let id = r.oid(fmt)?;
                let carrier = r.oid(fmt)?;
                let count = r.count_bounded(fmt.oid_len() + 32)?;
                let mut gitlinks = BTreeMap::new();
                for _ in 0..count {
                    let sub_id = r.oid(fmt)?;
                    let sub_b31 = B31Digest::from_bytes(r.arr()?);
                    if gitlinks.insert(sub_id, sub_b31).is_some() {
                        return None;
                    }
                }
                let digest = B31Digest::from_bytes(r.arr()?);
                Some(Self::Tree { id, carrier, gitlinks, digest })
            }
            _ => None,
        }
    }
}

/// Verified checkpoints store H1 and H3 digests separately alongside an optional
/// 1-based index (`claims_id`, `0` = empty) into the manifest's deduplicated
/// ancestral unresolved-claim table (`g=` submodule assertions or copied v3 headers).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fact {
    Plain(B3Digest, B31Digest, usize, u32),
    Carrying(B3Digest, B31Digest, usize, u32),
    Named(B3Digest, B31Digest, usize, usize, u32), // h1, b31, legacy_gitlinks, asserted_gitlinks, claims_id
    Tree(B3Digest, usize, usize),                  // digest, height, legacy gitlink count
    Blob(B3Digest),
}

impl Fact {
    /// Maximum encoded size of a single `Fact` row:
    /// tag (1) + H1 digest (32) + H3 digest (32) + asserted (8) + claims_id (4) + height (2) + links (8) = 87 B.
    pub(super) const MAX_ENCODED_BYTES: usize = 1 + 32 + 32 + 8 + 4 + 2 + 8;

    fn is_valid(self) -> bool {
        match self {
            Self::Tree(_, height, _) => (1..=MAX_TREE_DEPTH).contains(&height),
            _ => true,
        }
    }

    pub(super) fn claims_id(self) -> u32 {
        match self {
            Self::Plain(_, _, _, c) | Self::Carrying(_, _, _, c) | Self::Named(_, _, _, _, c) => c,
            Self::Tree(..) | Self::Blob(..) => 0,
        }
    }

    fn encode(self, out: &mut Vec<u8>) {
        let (tag, digest, commit_extra, height, links) = match self {
            Self::Plain(d, h3, n, c) => (1, d, Some((h3, 0usize, c)), 0, n),
            Self::Carrying(d, h3, n, c) => (2, d, Some((h3, 0usize, c)), 0, n),
            Self::Tree(d, h, n) => (3, d, None, h, n),
            Self::Blob(d) => (4, d, None, 0, 0),
            Self::Named(d, h3, n, a, c) => (5, d, Some((h3, a, c)), 0, n),
        };
        out.push(tag);
        out.extend_from_slice(&digest);
        if let Some((h3, asserted, claims_id)) = commit_extra {
            out.extend_from_slice(h3.as_bytes());
            out.extend_from_slice(&(asserted as u64).to_le_bytes());
            out.extend_from_slice(&claims_id.to_le_bytes());
        }
        out.extend_from_slice(&(height as u16).to_le_bytes()); // MAX_TREE_DEPTH = 4096
        out.extend_from_slice(&(links as u64).to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let tag = r.arr::<1>()?[0];
        let dig = r.arr()?;
        let commit_extra = if matches!(tag, 1 | 2 | 5) {
            let b31 = B31Digest::from_bytes(r.arr()?);
            let asserted = usize::try_from(r.u64()?).ok()?;
            let claims_id = r.u32()?;
            Some((b31, asserted, claims_id))
        } else {
            None
        };
        let height = usize::from(r.u16()?);
        let links = usize::try_from(r.u64()?).ok()?;
        match (tag, height, links, commit_extra) {
            (1, 0, n, Some((h3, 0, c))) => Some(Self::Plain(dig, h3, n, c)),
            (2, 0, n, Some((h3, 0, c))) => Some(Self::Carrying(dig, h3, n, c)),
            (5, 0, n, Some((h3, a, c))) => Some(Self::Named(dig, h3, n, a, c)),
            (3, 1..=MAX_TREE_DEPTH, n, None) => Some(Self::Tree(dig, height, n)),
            (4, 0, 0, None) => Some(Self::Blob(dig)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Page {
    offset: u64,
    len: u16,
    checksum: B3Digest,
}

impl Page {
    #[cfg(test)]
    const ENCODED_BYTES: usize = 8 + 2 + 32;

    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.checksum);
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let page = Self { offset: r.u64()?, len: r.u16()?, checksum: r.arr()? };
        (usize::from(page.len) <= PAGE_LIMIT && page.offset.checked_add(u64::from(page.len)).is_some()).then_some(page)
    }
}

enum Block {
    Leaf(Vec<(GitOid, Fact)>),
    Branch(Vec<(GitOid, Page)>),
}

fn rows<T>(r: &mut Reader<'_>, fmt: ObjectFormat, decode: impl Fn(&mut Reader<'_>) -> Option<T>) -> Option<Vec<(GitOid, T)>> {
    let mut result = Vec::new();
    while !r.is_eof() && result.len() < FANOUT {
        result.push((r.oid(fmt)?, decode(r)?));
    }
    (r.is_eof() && !result.is_empty() && result.is_sorted_by(|a, b| a.0 < b.0)).then_some(result)
}

struct Run {
    slot: u8,
    count: usize,
    root: Page,
    file: Option<File>,
    loaded: HashMap<Page, Block>,
}

impl Run {
    // Distinguish a valid negative lookup from a broken run. Stop consulting
    // the latter immediately instead of retrying a bad page for every object.
    fn lookup(&mut self, common: &Path, oid: &GitOid) -> Option<Option<Fact>> {
        let mut page = self.root;
        for _ in 0..=MAX_LEVEL {
            if !self.loaded.contains_key(&page) {
                if self.file.is_none() {
                    let path = common.join("bolt-frontier").join(format!("pages-{}", self.slot));
                    let meta = fs::symlink_metadata(&path).ok()?;
                    if !meta.file_type().is_file() {
                        return None;
                    }
                    self.file = Some(File::open(path).ok()?);
                }
                let file = self.file.as_mut()?;
                let file_len = file.metadata().ok()?.len();
                if page.offset.checked_add(u64::from(page.len))? > file_len {
                    return None;
                }
                file.seek(SeekFrom::Start(page.offset)).ok()?;
                let mut bytes = vec![0; page.len.into()];
                file.read_exact(&mut bytes).ok()?;
                if hash_with_context_key(CONTEXT, &bytes) != page.checksum {
                    return None;
                }
                let mut r = Reader::new(&bytes);
                let block = match r.arr::<1>()?[0] {
                    0 => Block::Leaf(rows(&mut r, oid.format(), Fact::decode)?),
                    1..=MAX_LEVEL => Block::Branch(rows(&mut r, oid.format(), Page::decode)?),
                    _ => return None,
                };
                if self.loaded.len() >= 256 {
                    self.loaded.clear();
                }
                self.loaded.insert(page, block);
            }
            match self.loaded.get(&page)? {
                Block::Leaf(v) => return Some(v.binary_search_by_key(oid, |row| row.0).ok().map(|i| v[i].1)),
                Block::Branch(v) => {
                    let Some(row) = v.get(v.partition_point(|row| row.0 < *oid)) else {
                        return Some(None);
                    };
                    page = row.1;
                }
            }
        }
        None
    }

    fn write(dir: &Path, slot: u8, facts: &[(GitOid, Fact)]) -> Option<Self> {
        let mut top = None;
        atomic_write_new_file_unsynced(&dir.join(format!("pages-{slot}")), false, |out| {
            let mut offset = 0u64;
            let mut write = |bytes: &[u8]| {
                let p = Page { offset, len: bytes.len() as u16, checksum: hash_with_context_key(CONTEXT, bytes) };
                out.write_all(bytes).map_err(|e| e.to_string())?;
                offset += u64::from(p.len);
                Ok::<_, String>(p)
            };
            let mut level = Vec::new();
            let mut page = Vec::with_capacity(PAGE_LIMIT);
            for chunk in facts.chunks(FANOUT) {
                page.clear();
                page.push(0);
                for (oid, fact) in chunk {
                    page.extend_from_slice(oid.as_bytes());
                    fact.encode(&mut page);
                }
                level.push((chunk.last().unwrap().0, write(&page)?));
            }
            for height in 1..=MAX_LEVEL {
                if level.len() <= 1 {
                    break;
                }
                let mut parents = Vec::new();
                for chunk in level.chunks(FANOUT) {
                    page.clear();
                    page.push(height);
                    for (oid, child) in chunk {
                        page.extend_from_slice(oid.as_bytes());
                        child.encode(&mut page);
                    }
                    parents.push((chunk.last().unwrap().0, write(&page)?));
                }
                level = parents;
            }
            if level.len() != 1 {
                return Err("frontier index tree depth exceeded".into());
            }
            top = Some(level[0].1);
            Ok(())
        })
        .ok()?;
        Some(Self { slot, count: facts.len(), root: top?, file: None, loaded: HashMap::new() })
    }
}

#[derive(Default)]
pub(super) struct Catalog {
    hot: BTreeMap<GitOid, Fact>,
    runs: Vec<Run>,
}

impl Catalog {
    /// Exact upper bound on `Catalog::encode` bytes (both SHA-1 and SHA-256):
    /// hot_count (4) + HOT * (MAX_OID_BYTES + Fact::MAX_ENCODED_BYTES)
    /// + runs_count (4) + RUNS * (slot (1) + count (4) + Page::ENCODED_BYTES).
    #[cfg(test)]
    pub(super) const MAX_ENCODED_BYTES: u64 = (4 + HOT * (MAX_OID_BYTES + Fact::MAX_ENCODED_BYTES) + 4 + RUNS * (1 + 4 + Page::ENCODED_BYTES)) as u64;

    pub(super) fn lookup(&mut self, common: &Path, oid: &GitOid) -> Option<Fact> {
        if let Some(fact) = self.hot.get(oid) {
            return Some(*fact);
        }
        for i in (0..self.runs.len()).rev() {
            match self.runs[i].lookup(common, oid) {
                Some(Some(fact)) => return Some(fact),
                Some(None) => {}
                None => {
                    self.runs.remove(i);
                }
            }
        }
        None
    }

    pub(super) fn extend(&mut self, dir: &Path, facts: impl Iterator<Item = (GitOid, Fact)>) -> Option<()> {
        let mut rows: Vec<_> = facts.filter(|&(_, f)| f.is_valid()).collect();
        if rows.len() + self.hot.len() <= HOT {
            self.hot.extend(rows);
            return Some(());
        }
        // Keep new rows ahead of older hot entries and sort stably so the newest fact always wins.
        rows.extend(std::mem::take(&mut self.hot));
        rows.sort_by_key(|&(oid, _)| oid);
        rows.dedup_by_key(|row| row.0);
        // Keep the largest (usually the clone) and rotate the other slots.
        if self.runs.len() == RUNS {
            let largest = self.runs.iter().max_by_key(|r| r.count)?.slot;
            self.runs.remove(self.runs.iter().position(|r| r.slot != largest)?);
        }
        let slot = (0..RUNS as u8).find(|&s| self.runs.iter().all(|r| r.slot != s))?;
        self.runs.push(Run::write(dir, slot, &rows)?);
        Some(())
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Option<()> {
        put_u32_count(out, self.hot.len())?;
        for (oid, fact) in &self.hot {
            out.extend_from_slice(oid.as_bytes());
            fact.encode(out);
        }
        put_u32_count(out, self.runs.len())?;
        for run in &self.runs {
            out.push(run.slot);
            put_u32_count(out, run.count)?;
            run.root.encode(out);
        }
        Some(())
    }

    pub(super) fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        let mut c = Self::default();
        for _ in 0..r.count(HOT)? {
            if c.hot.insert(r.oid(fmt)?, Fact::decode(r)?).is_some() {
                return None;
            }
        }
        for _ in 0..r.count(RUNS)? {
            let slot = r.arr::<1>()?[0];
            if usize::from(slot) >= RUNS || c.runs.iter().any(|run| run.slot == slot) {
                return None;
            }
            let count = usize::try_from(r.u32()?).ok()?;
            c.runs.push(Run { slot, count, root: Page::decode(r)?, file: None, loaded: HashMap::new() });
        }
        Some(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_encoded_bytes_covers_maximal_sha256_named_catalog() {
        let mut catalog = Catalog::default();
        for i in 0..HOT {
            let mut oid = [0u8; 32];
            oid[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            catalog.hot.insert(GitOid::Sha256(oid), Fact::Named([0x11; 32], B31Digest::from_bytes([0x22; 32]), 1, 2, 3));
        }
        for slot in 0..RUNS {
            catalog.runs.push(Run {
                slot: slot as u8,
                count: 10_000_000,
                root: Page { offset: 1234, len: PAGE_LIMIT as u16, checksum: [0x55; 32] },
                file: None,
                loaded: HashMap::new(),
            });
        }
        let mut encoded = Vec::new();
        catalog.encode(&mut encoded).expect("maximal catalog must encode");
        assert!(encoded.len() > 16 * 1024, "maximal SHA-256 named catalog exceeds 16 KiB: {}", encoded.len());
        assert!(
            encoded.len() as u64 <= Catalog::MAX_ENCODED_BYTES,
            "encoded length {} exceeds Catalog::MAX_ENCODED_BYTES {}",
            encoded.len(),
            Catalog::MAX_ENCODED_BYTES
        );
        let mut reader = Reader::new(&encoded);
        let decoded = Catalog::decode(&mut reader, ObjectFormat::Sha256).expect("maximal catalog must decode");
        assert_eq!(decoded.hot.len(), HOT);
        assert_eq!(decoded.runs.len(), RUNS);
        assert!(reader.is_eof());
    }
}
