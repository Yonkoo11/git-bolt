//! The digests of files and directories (`SPEC.md §3.1` and `§3.2`), and what a tag leads to.

use super::ChainError;
use super::cache::{DigestCache, Tree};
use super::held::Held;
use crate::canonical::{MAX_TREE_DEPTH, SMALL_FILE, Target, directory_hasher, encode_tree_entry, file_hasher, hash_directory, hash_file};
use crate::digest::B3Digest;
use crate::git::{GitOid, GitRepo, ObjKind, check_git_tree, parse_tag_target, tree_entry_at};
use blake3_servil_core::convenience::Hasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};

/// Hashes the content of a file.
pub(crate) fn hash_content(size: u64, content: &mut (impl Read + ?Sized)) -> io::Result<B3Digest> {
    let mut buf = [0u8; SMALL_FILE];
    if let Ok(len) = usize::try_from(size)
        && len <= SMALL_FILE
    {
        content.read_exact(&mut buf[..len])?;
        return Ok(hash_file(&buf[..len]));
    }
    let mut hasher = file_hasher();
    let mut left = size;
    while left > 0 {
        let part = &mut buf[..usize::try_from(left).map_or(SMALL_FILE, |left| left.min(SMALL_FILE))];
        content.read_exact(part)?;
        hasher.update(part);
        left -= part.len() as u64;
    }
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn file_digest(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    if let Some(known) = cache.file(oid) {
        return Ok(known);
    }
    let digest = repo.stream_object(oid, ChainError::from, |kind, size, content| match kind {
        ObjKind::Blob => hash_content(size, content).map_err(|e| ChainError::failed(format!("read file {}: {e}", oid.to_hex()))),
        _ => Err(ChainError::malformed(format!("{} is a {}, where there has to be a file", oid.to_hex(), kind.as_str()))),
    })?;
    cache.add_file(*oid, digest);
    Ok(digest)
}

fn read_tree(repo: &mut GitRepo, oid: &GitOid) -> Result<Vec<u8>, ChainError> {
    match repo.read_object(oid)? {
        (ObjKind::Tree, raw) => Ok(raw),
        (kind, _) => Err(ChainError::malformed(format!("{} is a {}, where there has to be a directory", oid.to_hex(), kind.as_str()))),
    }
}

/// How much of a canonical tree is collected before it is hashed, so that a small one, as most
/// are, is hashed in one go.
const MAX_ENCODED_BYTES: usize = if cfg!(test) { 64 } else { 16 * 1024 };

/// A directory that the walk is inside of.
#[derive(Default)]
struct Open {
    /// Where the entry starts that the walk is at.
    at: usize,
    /// The canonical tree so far, except for what `hasher` already has.
    encoded: Vec<u8>,
    hasher: Option<Hasher>,
    height: usize,
    submodules: bool,
}

impl Open {
    fn close(&mut self) -> Tree {
        let digest = match &mut self.hasher {
            None => hash_directory(&self.encoded),
            Some(hasher) => {
                hasher.update(&self.encoded);
                *hasher.finalize().as_bytes()
            }
        };
        Tree { digest, height: self.height + 1, submodules: self.submodules }
    }
}

pub(super) fn tree_digest(repo: &mut GitRepo, root: &GitOid, cache: &mut DigestCache) -> Result<Tree, ChainError> {
    tree_digest_with(repo, root, &BTreeMap::new(), cache)
}

/// The two older formats give some submodules a digest. All of these have to be there.
pub(super) fn tree_digest_with(
    repo: &mut GitRepo,
    root: &GitOid,
    submodules: &BTreeMap<GitOid, B3Digest>,
    cache: &mut DigestCache,
) -> Result<Tree, ChainError> {
    // These depend on `submodules`, so they are of no use to anybody else.
    let mut with_submodules: HashMap<GitOid, Tree> = HashMap::new();
    let mut found: HashSet<GitOid> = HashSet::new();
    let known = |cache: &mut DigestCache, own: &HashMap<GitOid, Tree>, oid: &GitOid| {
        own.get(oid).copied().or_else(|| cache.tree(oid).filter(|tree| submodules.is_empty() || !tree.submodules))
    };
    if submodules.is_empty()
        && let Some(tree) = known(cache, &with_submodules, root)
    {
        return Ok(tree);
    }

    let too_deep = || ChainError::malformed(format!("there are more than {MAX_TREE_DEPTH} directories within one another"));
    let format = repo.object_format;
    let mut stack: Held<Open> = Held::new(ObjKind::Tree);
    // The directory to go into next, and the one that the walk has just come out of, for the entry of
    // its parent that it is at.
    let mut next = Some(*root);
    let mut finished: Option<Tree> = None;
    loop {
        if let Some(oid) = next.take() {
            // This also ends a walk through a directory that is somewhere within itself.
            if stack.len() >= MAX_TREE_DEPTH {
                return Err(too_deep());
            }
            let raw = read_tree(repo, &oid)?;
            // The whole of it is checked before anything in it is looked up.
            check_git_tree(&raw, format).map_err(ChainError::malformed)?;
            cache.record_input(&oid);
            stack.push(oid, raw, Open::default());
        }
        let depth = stack.len();
        let (oid, raw, open) = stack.top(repo)?.expect("the walk returns when it comes out of the root");
        let Some(entry) = tree_entry_at(raw, open.at, format).map_err(ChainError::malformed)? else {
            let tree = open.close();
            if submodules.is_empty() || !tree.submodules {
                cache.add_tree(oid, tree);
            } else {
                with_submodules.insert(oid, tree);
            }
            stack.pop();
            if stack.len() > 0 {
                finished = Some(tree);
                continue;
            }
            if found.len() != submodules.len() {
                return Err(ChainError::malformed("a header of the commit gives a digest for a submodule that is not there"));
            }
            return Ok(tree);
        };
        let target = if entry.is_dir() {
            let Some(child) = finished.take().or_else(|| known(cache, &with_submodules, &entry.oid)) else {
                next = Some(entry.oid);
                continue;
            };
            if depth + child.height > MAX_TREE_DEPTH {
                return Err(too_deep());
            }
            open.height = open.height.max(child.height);
            open.submodules |= child.submodules;
            Target::Directory(child.digest)
        } else if entry.is_submodule() {
            open.submodules = true;
            match submodules.get(&entry.oid) {
                Some(digest) => {
                    found.insert(entry.oid);
                    Target::OldSubmodule(*digest)
                }
                None => Target::Submodule(entry.oid),
            }
        } else {
            Target::File(file_digest(repo, &entry.oid, cache)?)
        };
        encode_tree_entry(&mut open.encoded, entry.mode, entry.name, &target);
        if open.encoded.len() >= MAX_ENCODED_BYTES {
            open.hasher.get_or_insert_with(directory_hasher).update(&open.encoded);
            open.encoded.clear();
        }
        open.at = entry.end;
    }
}

/// Follows tag objects to what they are about. `on_tag` gets each of them, from the outermost in.
/// The object at the end is not read.
pub(crate) fn follow_tags(repo: &mut GitRepo, start: &GitOid, mut on_tag: impl FnMut(&[u8])) -> Result<(ObjKind, GitOid), ChainError> {
    const MAX_TAGS: usize = 64;
    let (mut oid, mut stated) = (*start, None);
    for _ in 0..=MAX_TAGS {
        let kind = repo.object_info(&oid)?.0;
        if let Some(stated) = stated.filter(|stated| *stated != kind) {
            return Err(ChainError::malformed(format!("a tag says that {} is a {}, but it is a {}", oid.to_hex(), ObjKind::as_str(stated), kind.as_str())));
        }
        if kind != ObjKind::Tag {
            return Ok((kind, oid));
        }
        let (_, raw) = repo.read_object(&oid)?;
        on_tag(&raw);
        let (target, kind) = parse_tag_target(&raw, repo.object_format).map_err(ChainError::malformed)?;
        (oid, stated) = (target, Some(kind));
    }
    Err(ChainError::malformed(format!("there are more than {MAX_TAGS} tags on one another")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonical_tree;
    use crate::git::TestRepo;

    /// The definition in `SPEC.md`, without any of the walk's economies.
    fn plainly(repo: &mut GitRepo, oid: &GitOid) -> B3Digest {
        let raw = read_tree(repo, oid).unwrap();
        let (mut entries, mut at) = (Vec::new(), 0);
        while let Some(entry) = tree_entry_at(&raw, at, repo.object_format).unwrap() {
            let target =
                if entry.is_dir() { Target::Directory(plainly(repo, &entry.oid)) } else { Target::File(hash_file(&repo.read_object(&entry.oid).unwrap().1)) };
            entries.push((entry.mode, entry.name, target));
            at = entry.end;
        }
        hash_directory(&canonical_tree(&entries).unwrap())
    }

    /// In tests the walk keeps only 512 bytes of raw trees and hashes every 64 bytes, so this one
    /// lets go of every directory above it, and comes back to each in the middle.
    #[test]
    fn a_walk_that_lets_go_of_the_directories_above_gives_the_same_digest() {
        let mut test = TestRepo::new();
        let file = |text: String| test.write(ObjKind::Blob, text.as_bytes());
        let mut root = test.tree(&[("100644", "last", file("deepest\n".to_owned()))]);
        for level in 0..12 {
            let long = |letter: &str| format!("{letter}-{}", "n".repeat(40));
            let beside = |text: &str| test.tree(&[("100755", "file", file(format!("{text} {level}\n")))]);
            root = test.tree(&[
                ("100644", &long("a"), file(format!("a {level}\n"))),
                ("120000", &long("b"), file(format!("b {level}\n"))),
                ("40000", "m1", beside("one")),
                ("40000", "m5", root),
                ("40000", "m9", beside("nine")),
                ("100644", &long("y"), file(format!("y {level}\n"))),
            ]);
        }
        let tree = tree_digest(&mut test.repo, &root, &mut DigestCache::default()).unwrap();
        assert_eq!((tree.digest, tree.height, tree.submodules), (plainly(&mut test.repo, &root), 13, false));
    }

    /// A digest that a commit gives for a submodule does not make every directory without one be read
    /// again for each commit, and what depends on it is not remembered.
    #[test]
    fn only_directories_with_submodules_depend_on_what_the_commit_says() {
        let mut test = TestRepo::new();
        let (sub, other) = (GitOid::Sha1([1; 20]), GitOid::Sha1([2; 20]));
        let plain = test.tree(&[("100644", "file", test.write(ObjKind::Blob, b"x\n"))]);
        let root = test.tree(&[("40000", "plain", plain), ("160000", "sub", sub)]);
        let mut cache = DigestCache::default();
        let stated = BTreeMap::from([(sub, [7; 32])]);
        let with = tree_digest_with(&mut test.repo, &root, &stated, &mut cache).unwrap();
        assert!(with.submodules && cache.hashed_tree(&plain).is_some() && cache.hashed_tree(&root).is_none());
        let without = tree_digest(&mut test.repo, &root, &mut cache).unwrap();
        assert!(without.submodules && without.digest != with.digest);
        assert_eq!(tree_digest_with(&mut test.repo, &root, &stated, &mut cache).unwrap(), with);
        let other = BTreeMap::from([(other, [7; 32])]);
        for (tree, stated) in [(&root, &other), (&plain, &stated)] {
            assert!(tree_digest_with(&mut test.repo, tree, stated, &mut cache).unwrap_err().message.contains("that is not there"));
        }
    }

    #[test]
    fn directories_within_one_another_have_a_limit() {
        let mut test = TestRepo::new();
        let mut dirs = vec![test.tree(&[])];
        for n in 0..MAX_TREE_DEPTH {
            dirs.push(test.tree(&[("40000", "d", dirs[n])]));
        }
        let mut cache = DigestCache::default();
        let mut height = |oid: &GitOid, cache: &mut DigestCache| tree_digest(&mut test.repo, oid, cache).map(|tree| tree.height).map_err(|e| e.message);
        let too_deep = Err(format!("there are more than {MAX_TREE_DEPTH} directories within one another"));
        let (last, more) = (&dirs[MAX_TREE_DEPTH - 1], &dirs[MAX_TREE_DEPTH]);
        assert_eq!(height(more, &mut cache), too_deep);
        assert_eq!(height(last, &mut cache), Ok(MAX_TREE_DEPTH));
        assert_eq!(height(more, &mut cache), too_deep, "also when those in it are known");
        // No hash function gives such an ID. But in a repository that is damaged, any file can be there for an object.
        let id = GitOid::Sha1([0x11; 20]);
        std::fs::copy(test.loose(&test.tree(&[("40000", "d", id)])), test.loose(&id)).unwrap();
        assert_eq!(tree_digest(&mut test.repo, &id, &mut cache).map_err(|e| e.message).map(|tree| tree.height), too_deep);
    }
}
