//! The digests that versions 1 to 5 gave a commit and its files (`LEGACY.md`). They are in the names and
//! messages of tags that were published, so they can be checked for ever. Nothing else uses them, and
//! nothing is computed before one is asked for.

use super::cache::DigestCache;
use super::hash::tree_digest_with;
use super::held::Held;
use super::verify::read_commit;
use super::{ChainError, ChainErrorKind};
use crate::canonical::{HeaderBlocks, canonical_commit, hash_commit, is_v3_stamp, split_header_body};
use crate::digest::{B3Digest, Digest, Format};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, parent_at, parse_commit};
use crate::hex::decode_lower_hex;
use std::collections::{BTreeMap, HashMap, HashSet};

type Submodules = BTreeMap<GitOid, B3Digest>;

/// The digests of the commits that were computed so far.
#[derive(Default)]
pub(super) struct OldDigests {
    v3: HashMap<GitOid, B3Digest>,
    h1: HashMap<GitOid, B3Digest>,
}

/// The fields `bolt-tree`, `bolt-parent` and `bolt-gitlink` that versions 1 and 2 wrote, if they are for
/// the directory of this commit.
#[derive(Default)]
struct FirstStamp {
    tree: Option<(GitOid, B3Digest)>,
    parents: Vec<B3Digest>,
    submodules: Submodules,
}

fn malformed(what: impl std::fmt::Display) -> ChainError {
    ChainError::malformed(format!("malformed stamp of an older git-bolt: {what}"))
}

fn id(text: &[u8], format: ObjectFormat) -> Result<GitOid, ChainError> {
    std::str::from_utf8(text).map_err(|e| e.to_string()).and_then(|text| GitOid::from_hex(text, format)).map_err(malformed)
}

fn digest(text: &[u8]) -> Result<B3Digest, ChainError> {
    std::str::from_utf8(text).map_err(|e| e.to_string()).and_then(decode_lower_hex).map_err(malformed)
}

/// Adds a digest for a submodule, unless there is another one for it.
fn add(submodules: &mut Submodules, id: GitOid, digest: B3Digest) -> Result<(), ChainError> {
    match submodules.insert(id, digest) {
        Some(earlier) if earlier != digest => Err(malformed("two digests for one submodule")),
        _ => Ok(()),
    }
}

fn fields(raw: &[u8]) -> impl Iterator<Item = (&[u8], bool)> {
    HeaderBlocks::new(split_header_body(raw).0).filter_map(|field| Some((field.first?, field.raw.len() != field.first?.len())))
}

impl FirstStamp {
    fn read(raw: &[u8], tree: &GitOid, parents: usize) -> Result<Self, ChainError> {
        let (mut found, format) = (Self::default(), tree.format());
        let (mut any_tree, mut any_other) = (false, false);
        for (line, goes_on) in fields(raw) {
            let mut words = line.split(|&b| b == b' ');
            let name = words.next().unwrap_or_default();
            if !matches!(name, b"bolt-tree" | b"bolt-parent" | b"bolt-gitlink") || line.len() == name.len() {
                continue;
            }
            *(if name == b"bolt-tree" { &mut any_tree } else { &mut any_other }) = true;
            // Other words are for other programs.
            let word = words.next().unwrap_or_default();
            if word != b"blake3" {
                if !(1..=64).contains(&word.len()) || !word.iter().all(u8::is_ascii_graphic) {
                    return Err(malformed("a field without a name of a format"));
                }
                continue;
            }
            let words: Vec<&[u8]> = words.collect();
            match (name, &words[..]) {
                _ if goes_on => return Err(malformed("a field that goes on in a second line")),
                (b"bolt-tree", [oid, stated]) if found.tree.is_none() => found.tree = Some((id(oid, format)?, digest(stated)?)),
                (b"bolt-parent", [stated]) => found.parents.push(digest(stated)?),
                (b"bolt-gitlink", [oid, stated]) => add(&mut found.submodules, id(oid, format)?, digest(stated)?)?,
                _ => return Err(malformed(format_args!("{:?}", String::from_utf8_lossy(&line[..line.len().min(120)])))),
            }
        }
        let none = found.tree.is_none();
        if any_other && !any_tree || none && !(found.parents.is_empty() && found.submodules.is_empty()) {
            return Err(malformed("there is no `bolt-tree` field"));
        }
        if !none && found.parents.len() != parents {
            return Err(malformed("it has not one `bolt-parent` field for each parent"));
        }
        // Someone changed the commit after it was stamped, so the fields say nothing.
        Ok(if found.tree.is_some_and(|(id, _)| id == *tree) { found } else { Self::default() })
    }
}

/// The digests of submodules in the stamps of versions 3 to 5 that are for the directory of this commit.
fn third_stamp(raw: &[u8], tree: &GitOid) -> Result<Option<Submodules>, ChainError> {
    let pair = |text: &str, format| {
        let (oid, stated) = text.split_once(':').ok_or_else(|| malformed("a part without a digest"))?;
        Ok::<_, ChainError>((id(oid.as_bytes(), format)?, digest(stated.as_bytes())?))
    };
    let mut found: Option<Submodules> = None;
    for (line, goes_on) in fields(raw).filter(|(line, _)| is_v3_stamp(line)) {
        let line = std::str::from_utf8(line).map_err(malformed)?;
        let mut words = line.split(' ').skip(2);
        let format = words.next().and_then(ObjectFormat::from_name).filter(|_| !goes_on).ok_or_else(|| malformed("no format of IDs"))?;
        let stated = words.next().and_then(|word| word.strip_prefix("t=")).ok_or_else(|| malformed("no directory"))?;
        let (stated, _) = pair(stated, format)?;
        let mut submodules = Submodules::new();
        for word in words {
            if let Some(submodule) = word.strip_prefix("g=") {
                let (oid, digest) = pair(submodule, format)?;
                if submodules.insert(oid, digest).is_some() {
                    return Err(malformed("a submodule that is there twice"));
                }
            } else {
                pair(word.strip_prefix("p=").ok_or_else(|| malformed("an unknown part"))?, format)?;
            }
        }
        if stated == *tree && found.replace(submodules.clone()).is_some_and(|earlier| earlier != submodules) {
            return Err(malformed("two for one directory, with different digests for submodules"));
        }
    }
    Ok(found)
}

/// A commit whose parents' digests are being computed.
struct Open {
    files: B3Digest,
    parents: usize,
    next_parent: usize,
}

impl Open {
    fn new(repo: &mut GitRepo, oid: &GitOid, raw: &[u8], format: Format, cache: &mut DigestCache) -> Result<Self, ChainError> {
        let (tree, parents) = parse_commit(raw, repo.object_format).map_err(ChainError::malformed)?;
        let first = FirstStamp::read(raw, &tree, parents.len())?;
        let submodules = if format == Format::V3 { third_stamp(raw, &tree)? } else { None };
        let files = tree_digest_with(repo, &tree, &submodules.unwrap_or(first.submodules), cache)?.digest;
        if let Some((_, stated)) = first.tree.filter(|(_, stated)| format == Format::H1 && *stated != files) {
            return Err(wrong("directory", &stated, &files, oid));
        }
        Ok(Self { files, parents: parents.len(), next_parent: 0 })
    }
}

fn wrong(what: &str, stated: &B3Digest, computed: &B3Digest, commit: &GitOid) -> ChainError {
    let (stated, computed) = (Digest { format: Format::H1, bytes: *stated }, Digest { format: Format::H1, bytes: *computed });
    ChainError::mismatch(*commit, format!("the stamp of an older git-bolt on commit {} says {stated} for its {what}, which has {computed}", commit.to_hex()))
}

/// The digest of the files of a commit.
pub(super) fn files(repo: &mut GitRepo, commit: &GitOid, format: Format, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    let raw = read_commit(repo, commit)?;
    Ok(Open::new(repo, commit, &raw, format, cache)?.files)
}

impl OldDigests {
    /// The commit with this digest, if this run has come across it.
    pub(super) fn commit_with(&self, stated: Digest) -> Option<GitOid> {
        let known = if stated.format == Format::V3 { &self.v3 } else { &self.h1 };
        known.iter().filter(|(_, digest)| **digest == stated.bytes).map(|(oid, _)| *oid).min()
    }

    /// The digest of a commit with all of its history. In `blake3`, the stamps of versions 1 and 2 in
    /// that history have to be right.
    pub(super) fn digest(&mut self, repo: &mut GitRepo, tip: &GitOid, format: Format, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
        let known = if format == Format::V3 { &mut self.v3 } else { &mut self.h1 };
        let mut stack: Held<Open> = Held::new(ObjKind::Commit);
        let mut inside = HashSet::new();
        let mut next = Some(*tip);
        loop {
            if let Some(oid) = next.take()
                && !known.contains_key(&oid)
            {
                if !inside.insert(oid) {
                    return Err(ChainError::malformed(format!("commit {} has itself in its history", oid.to_hex())));
                }
                let raw = read_commit(repo, &oid)?;
                let open = Open::new(repo, &oid, &raw, format, cache)?;
                if open.parents > 0 && repo.is_shallow_graft(&oid) {
                    return Err(ChainError::shallow(&oid));
                }
                stack.push(oid, raw, open);
            }
            let Some((oid, raw, open)) = stack.top(repo)? else {
                return known.get(tip).copied().ok_or_else(|| ChainError::failed("the walk ended before its first commit"));
            };
            if open.next_parent < open.parents {
                next = Some(parent_at(raw, open.next_parent, oid.format()).map_err(ChainError::malformed)?);
                open.next_parent += 1;
                continue;
            }
            let (tree, parents) = parse_commit(raw, oid.format()).map_err(ChainError::malformed)?;
            let digests: Option<Vec<B3Digest>> = parents.iter().map(|parent| known.get(parent).copied()).collect();
            let digests = digests.ok_or_else(|| ChainError::new(ChainErrorKind::Failed, "the walk left out a parent"))?;
            if format == Format::H1 {
                let stated = FirstStamp::read(raw, &tree, parents.len())?.parents;
                if let Some((stated, computed)) = stated.iter().zip(&digests).find(|(stated, computed)| stated != computed) {
                    return Err(wrong("parent", stated, computed, &oid));
                }
            }
            let digest = hash_commit(format, &canonical_commit(format, &open.files, &digests, raw));
            stack.pop();
            inside.remove(&oid);
            known.insert(oid, digest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(fields: &str) -> Vec<u8> {
        let (tree, digest) = ("11".repeat(20), "dd".repeat(32));
        let fields = fields.replace("TREE", &tree).replace("OTHER", &"22".repeat(20)).replace("DIGEST", &digest).replace("ELSE", &"ee".repeat(32));
        format!("tree {tree}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n{fields}\nx\n").into_bytes()
    }

    const TREE: GitOid = GitOid::Sha1([0x11; 20]);

    /// `LEGACY.md` §2.1. Each of these commits has one parent.
    #[test]
    fn stamps_of_versions_1_and_2_are_read_strictly() {
        let read = |fields: &str| FirstStamp::read(&with(fields), &TREE, 1).map_err(|e| e.message);
        let right = "bolt-tree blake3 TREE DIGEST\nbolt-parent blake3 ELSE\n";
        let found = read(&format!("{right}bolt-gitlink blake3 OTHER ELSE\nbolt-gitlink blake3 OTHER ELSE\n")).unwrap();
        assert_eq!((found.tree, found.parents), (Some((TREE, [0xdd; 32])), vec![[0xee; 32]]));
        assert_eq!(found.submodules, Submodules::from([(GitOid::Sha1([0x22; 20]), [0xee; 32])]));
        // For another directory, for another program, and none at all.
        for fields in [&*right.replace("TREE", "OTHER"), "bolt-tree other x\nbolt-parent other y\n goes on\n", "bolt-trees blake3 x\n", "bolt-tree\n", ""] {
            let found = read(fields).unwrap();
            assert!(found.tree.is_none() && found.parents.is_empty() && found.submodules.is_empty(), "{fields}");
        }
        let long = format!("bolt-tree {} x\n", "x".repeat(65));
        for (fields, why) in [
            ("bolt-tree blake3 TREE DIGEST\n", "it has not one `bolt-parent` field for each parent"),
            (&format!("{right}bolt-parent blake3 ELSE\n"), "it has not one `bolt-parent` field for each parent"),
            ("bolt-parent blake3 ELSE\n", "there is no `bolt-tree` field"),
            ("bolt-parent other x\n", "there is no `bolt-tree` field"),
            ("bolt-tree other x\nbolt-gitlink blake3 OTHER ELSE\n", "there is no `bolt-tree` field"),
            ("bolt-tree other x\nbolt-parent blake3 ELSE\n", "there is no `bolt-tree` field"),
            (&format!("bolt-tree blake3 TREE DIGEST\n{right}"), "\"bolt-tree blake3 1111"),
            ("bolt-tree blake3 TREE\n", "\"bolt-tree blake3 1111"),
            ("bolt-tree blake3 TREE DIGEST \n", "\"bolt-tree blake3 1111"),
            ("bolt-tree blake3 TREE DIGEST\n goes on\nbolt-parent blake3 ELSE\n", "a field that goes on in a second line"),
            (&right.replace("DIGEST", &"DD".repeat(32)), "hex"),
            (&format!("{right}bolt-gitlink blake3 OTHER ELSE\nbolt-gitlink blake3 OTHER DIGEST\n"), "two digests for one submodule"),
            ("bolt-tree  x\n", "a field without a name of a format"),
            ("bolt-tree caf\u{e9} x\n", "a field without a name of a format"),
            (&long, "a field without a name of a format"),
        ] {
            let said = read(fields).map(drop).unwrap_err();
            assert!(said.contains(why), "{fields}: {said}");
        }
    }

    /// `LEGACY.md` §2.2
    #[test]
    fn only_the_submodules_are_taken_from_stamps_of_versions_3_to_5() {
        let read = |fields: &str| third_stamp(&with(fields), &TREE).map_err(|e| e.message);
        let right = "bolt-links blake3-v3 sha1 t=TREE:DIGEST p=OTHER:DIGEST g=OTHER:ELSE\n";
        let found = Submodules::from([(GitOid::Sha1([0x22; 20]), [0xee; 32])]);
        assert_eq!(read(right), Ok(Some(found.clone())));
        assert_eq!(read(&right.repeat(2)), Ok(Some(found)));
        assert_eq!(read("bolt-links blake3-v3 sha1 t=TREE:DIGEST\n"), Ok(Some(Submodules::new())));
        assert_eq!(read(&right.replace("t=TREE", "t=OTHER")), Ok(None));
        assert_eq!(read("bolt-links b31 what\n"), Ok(None));
        for (fields, why) in [
            ("bolt-links blake3-v3\n".to_owned(), "no format of IDs"),
            (right.replace(" sha1", ""), "no format of IDs"),
            (right.replace("sha1", "md5"), "no format of IDs"),
            (right.replace('\n', "\n goes on\n"), "no format of IDs"),
            ("bolt-links blake3-v3 sha1 p=OTHER:DIGEST\n".to_owned(), "no directory"),
            (right.replace(":DIGEST p", " p"), "a part without a digest"),
            (right.replace("p=", "x="), "an unknown part"),
            (right.replace('\n', " g=OTHER:ELSE\n"), "a submodule that is there twice"),
            (right.to_owned() + &right.replace("ELSE", "DIGEST"), "two for one directory, with different digests for submodules"),
        ] {
            let said = read(&fields).unwrap_err();
            assert!(said.contains(why), "{fields}: {said}");
        }
    }
}
