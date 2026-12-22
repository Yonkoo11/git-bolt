//! The stamp of a commit (`SPEC.md §4`): a line in its header with the digests of its directory and of
//! its parents, each beside its Git ID. When `git commit --amend` or GitHub copies the line to another
//! commit, what it says stays true, but only what it says about that commit's own directory and parents
//! is used.

use super::ChainError;
use crate::base32;
use crate::canonical::{HeaderBlocks, split_header_body};
use crate::digest::{B3Digest, Digest, Format};
use crate::git::{GitOid, ObjectFormat};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

type Pair = (GitOid, B3Digest);

/// A well-formed line. It need not be about the commit that carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    tree: Pair,
    parents: Vec<GitOid>,
    /// What it states for each of the parents. There can be hundreds of thousands.
    digests: HashMap<GitOid, B3Digest>,
}

impl Record {
    pub fn new(tree: Pair, parents: Vec<Pair>) -> Result<Self, ChainError> {
        let mut digests = HashMap::with_capacity(parents.len());
        for &(id, digest) in &parents {
            if id.format() != tree.0.format() {
                return Err(malformed("IDs in two formats"));
            }
            if id == tree.0 {
                return Err(malformed("the ID of the directory is also that of a parent"));
            }
            if digests.insert(id, digest).is_some_and(|other| other != digest) {
                return Err(malformed("two digests for one parent"));
            }
        }
        Ok(Self { tree, parents: parents.into_iter().map(|(id, _)| id).collect(), digests })
    }

    pub fn format(&self) -> ObjectFormat {
        self.tree.0.format()
    }

    pub fn tree(&self) -> Pair {
        self.tree
    }

    /// The digest that it states for a parent, if it has one with this ID.
    pub(super) fn of_parent(&self, id: &GitOid) -> Option<B3Digest> {
        self.digests.get(id).copied()
    }

    /// Whether it names exactly this directory and these parents, in order. That says nothing about the digests.
    pub fn is_for(&self, tree: &GitOid, parents: &[GitOid]) -> bool {
        self.tree.0 == *tree && self.parents == parents
    }

    /// The line, without the line end.
    pub fn encode(&self) -> String {
        let mut line = format!("bolt-links b31 {}", self.format().as_str());
        let mut part = |name: char, id: &GitOid, digest| write!(line, " {name}={}:{}", id.to_hex(), base32::encode(digest, 1)).expect("to a string");
        part('t', &self.tree.0, &self.tree.1);
        self.parents.iter().for_each(|id| part('p', id, &self.digests[id]));
        line
    }

    /// Reads what follows `bolt-links b31`.
    fn decode(rest: &str) -> Result<Self, ChainError> {
        let mut words = rest.split(' ').skip(1);
        let format = words.next().and_then(ObjectFormat::from_name).ok_or_else(|| malformed("`sha1` or `sha256` is missing"))?;
        let mut parts = words.enumerate().map(|(n, word)| {
            let name = if n == 0 { "t=" } else { "p=" };
            let (id, digest) =
                word.strip_prefix(name).and_then(|pair| pair.split_once(':')).ok_or_else(|| malformed("expected t=<ID>:<digest>, then p= for each parent"))?;
            let id = GitOid::from_hex(id, format).map_err(|why| malformed(&why))?;
            match Digest::from_b3(digest).map_err(|why| malformed(&why))? {
                Digest { format: Format::B31, bytes } => Ok((id, bytes)),
                _ => Err(malformed("a digest in the format of git-bolt 5")),
            }
        });
        let tree = parts.next().unwrap_or_else(|| Err(malformed("the directory is missing")))?;
        Self::new(tree, parts.collect::<Result<_, _>>()?)
    }
}

fn malformed(why: &str) -> ChainError {
    ChainError::malformed(format!("malformed `bolt-links` line: {why}"))
}

/// What the header of a commit has of stamps.
#[derive(Debug, Default)]
pub(crate) struct Stamps {
    /// At most one for each format of IDs, so that a commit in a converted repository can keep the first.
    records: Vec<Record>,
    /// The names of other formats. Nobody looks at these stamps, and the names are for people to read.
    pub(crate) others: BTreeSet<String>,
}

impl Stamps {
    pub(crate) fn read(raw: &[u8]) -> Result<Self, ChainError> {
        let mut found = Self::default();
        for field in HeaderBlocks::new(split_header_body(raw).0) {
            let Some(line) = field.first else { continue };
            if line.starts_with(b"bolt-tree blake3 ") {
                found.note("blake3");
            }
            let Some(rest) = line.strip_prefix(b"bolt-links") else { continue };
            let rest = match rest.split_first() {
                None | Some((b'\t' | b'\r', _)) => return Err(malformed("it has no name of a format")),
                Some((b' ', rest)) => rest,
                Some(_) => continue,
            };
            let name = rest.split(|&b| b == b' ').next().unwrap_or_default();
            if !(1..=64).contains(&name.len()) || !name.iter().all(u8::is_ascii_graphic) {
                return Err(malformed("the name of the format is not one"));
            }
            if name != b"b31" {
                found.note(&String::from_utf8_lossy(name));
                continue;
            }
            if field.raw.len() != line.len() {
                return Err(malformed("it goes on in a second line"));
            }
            let record = Record::decode(std::str::from_utf8(rest).map_err(|_| malformed("it is not ASCII"))?)?;
            if found.of(record.format()).is_some() {
                return Err(malformed("there are two for the same format of IDs"));
            }
            found.records.push(record);
        }
        Ok(found)
    }

    /// Only the first few: a commit can hold millions of them.
    fn note(&mut self, name: &str) {
        if self.others.len() < 16 {
            self.others.insert(name.to_owned());
        }
    }

    pub(crate) fn of(&self, format: ObjectFormat) -> Option<&Record> {
        self.records.iter().find(|record| record.format() == format)
    }
}

/// How far the stamp of a commit covers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    None,
    /// It is for another directory or for other parents: `git commit --amend` copies it, for example.
    Copied,
    /// It is for this commit, but not all of it can be checked, because a part of the history is missing.
    Partial,
    /// It is for this commit, and everything in it is right.
    Verified,
}

impl Stamp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Copied => "copied",
            Self::Partial => "partial",
            Self::Verified => "verified",
        }
    }
}

/// The error about a commit whose stamp gives a wrong digest for its own directory or parent.
pub(super) fn wrong(what: &str, id: &GitOid, stated: &B3Digest, computed: &B3Digest, commit: GitOid) -> ChainError {
    let (stated, computed) = (Digest::new(*stated), Digest::new(*computed));
    ChainError::mismatch(commit, format!("the stamp of commit {} says {stated} for its {what} {}, which has {computed}", commit.to_hex(), id.to_hex()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> GitOid {
        GitOid::Sha1([n; 20])
    }

    fn read(lines: &str) -> Result<Stamps, ChainError> {
        Stamps::read(format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n{lines}\n\nmessage\nbolt-links b31\n", "a".repeat(40)).as_bytes())
    }

    #[test]
    fn a_line_is_read_as_it_is_written() {
        let record = Record::new((id(1), [2; 32]), vec![(id(3), [4; 32]), (id(5), [6; 32]), (id(3), [4; 32])]).unwrap();
        let line = record.encode();
        let found = read(&format!("{line}\nbolt-links b32 anything\nbolt-links blake3-v3 x\nbolt-tree blake3 x y\nbolt-linksx")).unwrap();
        assert_eq!(found.of(ObjectFormat::Sha1), Some(&record));
        assert!(found.of(ObjectFormat::Sha256).is_none());
        assert_eq!(found.others.into_iter().collect::<Vec<_>>(), ["b32", "blake3", "blake3-v3"]);
        assert!(record.is_for(&id(1), &[id(3), id(5), id(3)]));
        assert!(!record.is_for(&id(1), &[id(3), id(5)]) && !record.is_for(&id(2), &[id(3), id(5), id(3)]) && !record.is_for(&id(1), &[id(5), id(3), id(3)]));

        let (tree, parent) = line.split_once(" p=").unwrap();
        for wrong in [
            "bolt-links".to_owned(),
            "bolt-links\tb31".to_owned(),
            "bolt-links ".to_owned(),
            format!("bolt-links {}", "x".repeat(65)),
            "bolt-links b31".to_owned(),
            "bolt-links b31 sha1".to_owned(),
            format!("{line} "),
            format!("{line}\n more"),
            format!("{line}\n{line}"),
            line.replace("t=", "p="),
            line.replace(" p=", "  p="),
            line.replace(" p=", " g="),
            line.replace("sha1", "sha256"),
            line.replace("sha1", "md5"),
            line.replacen(':', "", 1),
            format!("{tree} p={}", &parent[1..]),
            format!("{tree} p={}:{}", id(3).to_hex(), base32::encode(&[4; 32], 0)),
            format!("{line} p={}:{}", id(3).to_hex(), base32::encode(&[5; 32], 1)),
            format!("{line} p={}:{}", id(1).to_hex(), base32::encode(&[5; 32], 1)),
        ] {
            assert!(read(&wrong).is_err(), "{wrong}");
        }
    }

    /// A commit of 64 MiB can have a stamp with 700,000 parents.
    #[test]
    fn a_stamp_with_very_many_parents_takes_no_time() {
        let parent = |n: u32| GitOid::Sha1(std::array::from_fn(|at| n.to_be_bytes().get(at).copied().unwrap_or(9)));
        let parents: Vec<Pair> = (0..120_000).map(|n| (parent(n), [4; 32])).collect();
        let start = std::time::Instant::now();
        let record = Record::new((id(1), [2; 32]), parents).unwrap();
        assert!((0..120_000).all(|n| record.of_parent(&parent(n)) == Some([4; 32])) && record.of_parent(&id(1)).is_none());
        assert!(start.elapsed().as_secs() < 5, "it took {:?}", start.elapsed());
    }
}
