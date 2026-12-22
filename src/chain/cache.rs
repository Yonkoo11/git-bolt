//! What is known of the objects that a run comes across. The commands that people run start with
//! nothing. The hooks go on from what an earlier one verified, as far as that still holds (`bolt-frontier/`).

use super::{ChainError, Stamp, Verified};
use crate::cache::{Fact, Frontier};
use crate::digest::B3Digest;
use crate::git::{GitOid, GitRepo, ObjKind};
use std::collections::HashMap;
use std::sync::Arc;

/// What is known of a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tree {
    pub(crate) digest: B3Digest,
    /// How many directories there are within one another, with this one.
    pub(crate) height: usize,
    /// Whether there is a submodule somewhere in it.
    pub(crate) submodules: bool,
}

/// `old` says that an earlier hook found it out.
#[derive(Clone, Copy)]
struct Known<T> {
    value: T,
    old: bool,
}

#[derive(Default)]
pub(super) struct DigestCache {
    files: HashMap<GitOid, Known<B3Digest>>,
    trees: HashMap<GitOid, Known<Tree>>,
    /// Commits that were verified with all of their history.
    commits: HashMap<GitOid, Known<Verified>>,
    /// Commits with something wrong in their history, and what that is.
    pub(super) failed: HashMap<GitOid, Arc<ChainError>>,
    /// How many commits this run verified itself, and how many of them have a complete stamp.
    pub(super) count: usize,
    pub(super) stamped: usize,
    frontier: Option<Box<Frontier>>,
}

impl DigestCache {
    pub(super) fn for_hook(repo: &GitRepo, reuse: bool) -> Self {
        Self { frontier: Frontier::open(repo, reuse).map(Box::new), ..Self::default() }
    }

    fn lookup(&mut self, oid: &GitOid) -> Option<Fact> {
        self.frontier.as_mut().and_then(|frontier| frontier.lookup(oid))
    }

    /// Every object that a result rests on has to be reported here.
    pub(super) fn record_input(&mut self, oid: &GitOid) {
        if let Some(frontier) = &mut self.frontier {
            frontier.record_input(oid);
        }
    }

    pub(super) fn commit(&mut self, oid: &GitOid) -> Option<Verified> {
        if let Some(known) = self.commits.get(oid) {
            return Some(known.value);
        }
        let Fact::Commit(digest, stamp) = self.lookup(oid)? else { return None };
        let value = Verified { digest: Some(digest), stamp, missing: None };
        self.commits.insert(*oid, Known { value, old: true });
        Some(value)
    }

    /// The same without asking the Frontier.
    pub(super) fn verified(&self, oid: &GitOid) -> Option<Verified> {
        self.commits.get(oid).map(|known| known.value)
    }

    /// The commit with this digest, if this run has come across it.
    pub(super) fn commit_with(&self, digest: &B3Digest) -> Option<GitOid> {
        self.commits.iter().filter(|(_, known)| known.value.digest == Some(*digest)).map(|(oid, _)| *oid).min()
    }

    /// Whether a commit was verified with all of its history, or something in that is known to be wrong.
    pub(super) fn is_settled(&mut self, oid: &GitOid) -> bool {
        self.failed.contains_key(oid) || self.commit(oid).is_some()
    }

    pub(super) fn add_commit(&mut self, oid: GitOid, value: Verified) {
        self.count += 1;
        self.stamped += usize::from(value.stamp == Stamp::Verified);
        self.commits.insert(oid, Known { value, old: false });
    }

    pub(super) fn file(&mut self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(digest) = self.hashed_file(oid) {
            return Some(digest);
        }
        let Fact::File(value) = self.lookup(oid)? else { return None };
        self.files.insert(*oid, Known { value, old: true });
        Some(value)
    }

    /// The same without asking the Frontier.
    pub(super) fn hashed_file(&self, oid: &GitOid) -> Option<B3Digest> {
        self.files.get(oid).map(|known| known.value)
    }

    pub(super) fn add_file(&mut self, oid: GitOid, value: B3Digest) {
        self.record_input(&oid);
        self.files.insert(oid, Known { value, old: false });
    }

    pub(super) fn tree(&mut self, oid: &GitOid) -> Option<Tree> {
        if let Some(tree) = self.hashed_tree(oid) {
            return Some(tree);
        }
        let Fact::Tree(value) = self.lookup(oid)? else { return None };
        self.trees.insert(*oid, Known { value, old: true });
        Some(value)
    }

    /// The same without asking the Frontier.
    pub(super) fn hashed_tree(&self, oid: &GitOid) -> Option<Tree> {
        self.trees.get(oid).map(|known| known.value)
    }

    pub(super) fn add_tree(&mut self, oid: GitOid, value: Tree) {
        self.trees.insert(oid, Known { value, old: false });
    }

    /// What this run computed itself.
    pub(super) fn computed(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        let files = self.files.iter().filter(|(_, file)| !file.old).map(|(&oid, file)| (ObjKind::Blob, oid, file.value));
        let trees = self.trees.iter().filter(|(_, tree)| !tree.old).map(|(&oid, tree)| (ObjKind::Tree, oid, tree.value.digest));
        let commits = self.commits.iter().filter(|(_, commit)| !commit.old).filter_map(|(&oid, commit)| Some((ObjKind::Commit, oid, commit.value.digest?)));
        files.chain(trees).chain(commits)
    }

    /// What this run verified, for the next hook. In a shallow clone that is no commit.
    pub(super) fn into_facts(self) -> Option<(Box<Frontier>, Vec<(GitOid, Fact)>)> {
        // The files of all commits of a long history would fill hundreds of megabytes and never be needed.
        const MAX_FILES_AND_TREES: usize = 1_000_000;
        let frontier = self.frontier?;
        let mut facts = Vec::new();
        if self.trees.len() + self.files.len() <= MAX_FILES_AND_TREES {
            facts.extend(self.trees.into_iter().filter(|(_, tree)| !tree.old).map(|(oid, tree)| (oid, Fact::Tree(tree.value))));
            facts.extend(self.files.into_iter().filter(|(_, file)| !file.old).map(|(oid, file)| (oid, Fact::File(file.value))));
        }
        if frontier.takes_commits() {
            let new = self.commits.into_iter().filter(|(_, commit)| !commit.old);
            facts.extend(new.filter_map(|(oid, commit)| Some((oid, Fact::Commit(commit.value.digest?, commit.value.stamp)))));
        }
        Some((frontier, facts))
    }

    /// Whether everything that was taken from an earlier hook still holds after a commit was written.
    pub(super) fn holds_after_stamp(&mut self) -> bool {
        self.frontier.as_mut().is_none_or(|frontier| frontier.after_stamp() || !frontier.used)
    }
}

/// Whatever was read has to be in the files that the Frontier is bound to, or these prove nothing about it.
#[test]
fn nothing_is_kept_when_something_was_read_from_another_file() {
    use super::Verifier;
    let mut test = crate::git::TestRepo::new();
    let file = test.write(ObjKind::Blob, b"x");
    for comes_and_goes in [true, false] {
        let mut verifier = Verifier::for_hook(&mut test.repo, true);
        if comes_and_goes {
            let late = verifier.repo.write_object(ObjKind::Blob, b"late").unwrap();
            verifier.hash_object(ObjKind::Blob, &late).unwrap();
            let hex = late.to_hex();
            std::fs::remove_file(verifier.repo.common_dir.join("objects").join(&hex[..2]).join(&hex[2..])).unwrap();
        }
        verifier.hash_object(ObjKind::Blob, &file).unwrap();
        let (frontier, facts) = verifier.into_facts().unwrap();
        assert_eq!(frontier.publish([0; 32], facts.into_iter()).is_some(), !comes_and_goes);
    }
}
