//! The index is a bag of optional memo entries, not a verification engine.
//! Small transactions replace just the bounded hot set in the manifest. Bulk
//! results are immutable sorted runs. Lookups read a root-to-leaf path, not a
//! million-row hash map. Each page is bound to its parent by a BLAKE3 digest.
//! Replacing a file concurrently or dropping an old run can only cause misses.
use super::{B3Digest, GitOid, ObjectFormat, Path, Reader, hash_with_context, put_u32_count};
use crate::canonical::MAX_TREE_DEPTH;
use crate::chain::{Stamp, Tree};
use crate::fsutil::{Durable, open_regular_file, write_whole};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

const CONTEXT: &str = "git-bolt frontier page v8";
const FANOUT: usize = 128;
const MAX_OID_BYTES: usize = 32;
const PAGE_LIMIT: usize = 1 + FANOUT * (MAX_OID_BYTES + Fact::MAX_ENCODED_BYTES);
const HOT: usize = 256;
const RUNS: usize = 4;
const MAX_LEVEL: u8 = 5; // 128^6 > 4 trillion records

/// What a hook verified, so that a later one can stop there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fact {
    /// Together with all of its history.
    Commit(B3Digest, Stamp),
    Tree(Tree),
    File(B3Digest),
}

impl Fact {
    /// What it is, the digest, and the height of a directory.
    pub(super) const MAX_ENCODED_BYTES: usize = 1 + 32 + 2;

    fn encode(self, out: &mut Vec<u8>) {
        let (what, digest, height) = match self {
            Self::File(digest) => (1, digest, None),
            Self::Tree(tree) => (if tree.submodules { 3 } else { 2 }, tree.digest, Some(tree.height as u16)),
            Self::Commit(digest, Stamp::Verified) => (4, digest, None),
            Self::Commit(digest, Stamp::Copied | Stamp::Partial) => (5, digest, None),
            Self::Commit(digest, Stamp::None) => (6, digest, None),
        };
        out.push(what);
        out.extend_from_slice(&digest);
        out.extend(height.iter().flat_map(|height| height.to_le_bytes()));
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let what = r.arr::<1>()?[0];
        let digest = r.arr()?;
        Some(match what {
            1 => Self::File(digest),
            2 | 3 => {
                let height = usize::from(r.u16()?);
                (1..=MAX_TREE_DEPTH).contains(&height).then_some(Self::Tree(Tree { digest, height, submodules: what == 3 }))?
            }
            4 => Self::Commit(digest, Stamp::Verified),
            5 => Self::Commit(digest, Stamp::Copied),
            6 => Self::Commit(digest, Stamp::None),
            _ => return None,
        })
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
        Some(Self { offset: r.u64()?, len: r.u16()?, checksum: r.arr()? })
    }
}

enum Block {
    Leaf(Vec<(GitOid, Fact)>),
    Branch(Vec<(GitOid, Page)>),
}

/// The rows of a page. Its checksum shows that they are as they were written.
fn rows<T>(r: &mut Reader<'_>, fmt: ObjectFormat, decode: impl Fn(&mut Reader<'_>) -> Option<T>) -> Option<Vec<(GitOid, T)>> {
    let mut result = Vec::new();
    while !r.is_eof() {
        result.push((r.oid(fmt)?, decode(r)?));
    }
    Some(result)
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
                    self.file = open_regular_file(&path, "file").ok()?;
                }
                let file = self.file.as_mut()?;
                file.seek(SeekFrom::Start(page.offset)).ok()?;
                let mut bytes = vec![0; page.len.into()];
                file.read_exact(&mut bytes).ok()?;
                if hash_with_context(CONTEXT, &bytes) != page.checksum {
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

    fn write(dir: &Path, like: &Path, slot: u8, facts: &[(GitOid, Fact)]) -> Option<Self> {
        let mut top = None;
        write_whole(&dir.join(format!("pages-{slot}")), Some(like), Durable::No, |out| {
            let mut offset = 0u64;
            let mut write = |bytes: &[u8]| {
                let p = Page { offset, len: bytes.len() as u16, checksum: hash_with_context(CONTEXT, bytes) };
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

    pub(super) fn extend(&mut self, dir: &Path, like: &Path, facts: impl Iterator<Item = (GitOid, Fact)>) -> Option<()> {
        let mut rows: Vec<_> = facts.collect();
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
        self.runs.push(Run::write(dir, like, slot, &rows)?);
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
    fn the_limit_is_the_size_of_a_full_catalog() {
        let mut catalog = Catalog::default();
        for i in 0..HOT {
            let mut oid = [0u8; 32];
            oid[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            catalog.hot.insert(GitOid::Sha256(oid), Fact::Tree(Tree { digest: [0x11; 32], height: i % MAX_TREE_DEPTH + 1, submodules: true }));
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
        assert_eq!(encoded.len() as u64, Catalog::MAX_ENCODED_BYTES);
        let mut reader = Reader::new(&encoded);
        let decoded = Catalog::decode(&mut reader, ObjectFormat::Sha256).expect("maximal catalog must decode");
        assert_eq!(decoded.hot, catalog.hot);
        assert_eq!(decoded.runs.len(), RUNS);
        assert!(reader.is_eof());
    }
}
