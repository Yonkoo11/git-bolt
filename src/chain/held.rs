//! The objects that a walk is inside of, from its start down.

use super::ChainError;
use crate::canonical::hash_with_context;
use crate::digest::B3Digest;
use crate::git::{GitOid, GitRepo, ObjKind};

/// The most object data that one walk keeps. A pack of a few hundred kilobytes can hold thousands
/// of large directories inside each other, or a long history of large commits.
const MAX_HELD_BYTES: usize = if cfg!(test) { 512 } else { 64 * 1024 * 1024 };

enum Raw {
    Kept(Vec<u8>),
    /// The digest of the bytes, to know them again when they are read a second time.
    LetGo(B3Digest),
}

struct Level<T> {
    oid: GitOid,
    raw: Raw,
    state: T,
}

/// When the objects take up more than [`MAX_HELD_BYTES`], it lets go of those nearest to the start,
/// which the walk comes back to last, and reads them again then.
pub(super) struct Held<T> {
    kind: ObjKind,
    levels: Vec<Level<T>>,
    bytes: usize,
    /// How many levels, from the start down, are without their bytes.
    let_go: usize,
}

fn fingerprint(raw: &[u8]) -> B3Digest {
    hash_with_context("git-bolt object that a walk let go of", raw)
}

impl<T> Held<T> {
    pub(super) fn new(kind: ObjKind) -> Self {
        Self { kind, levels: Vec::new(), bytes: 0, let_go: 0 }
    }

    pub(super) fn len(&self) -> usize {
        self.levels.len()
    }

    pub(super) fn push(&mut self, oid: GitOid, raw: Vec<u8>, state: T) {
        self.bytes += raw.len();
        self.levels.push(Level { oid, raw: Raw::Kept(raw), state });
        while self.bytes > MAX_HELD_BYTES && self.let_go + 1 < self.levels.len() {
            let level = &mut self.levels[self.let_go];
            if let Raw::Kept(raw) = &level.raw {
                self.bytes -= raw.len();
                level.raw = Raw::LetGo(fingerprint(raw));
            }
            self.let_go += 1;
        }
    }

    /// The object that the walk went into last and is still inside of.
    pub(super) fn top(&mut self, repo: &mut GitRepo) -> Result<Option<(GitOid, &[u8], &mut T)>, ChainError> {
        let Some(last) = self.levels.len().checked_sub(1) else { return Ok(None) };
        let level = &mut self.levels[last];
        if let Raw::LetGo(expected) = level.raw {
            let (kind, raw) = repo.read_object(&level.oid)?;
            if kind != self.kind || fingerprint(&raw) != expected {
                return Err(ChainError::seen_twice(level.oid, format!("{} {} has other bytes than a moment ago", self.kind.as_str(), level.oid.to_hex())));
            }
            self.bytes += raw.len();
            self.let_go = last;
            level.raw = Raw::Kept(raw);
        }
        let Raw::Kept(raw) = &level.raw else { unreachable!("it was read again above") };
        Ok(Some((level.oid, raw, &mut level.state)))
    }

    /// Leaves the object that [`Self::top`] returned.
    pub(super) fn pop(&mut self) -> Option<(GitOid, Vec<u8>, T)> {
        let level = self.levels.pop()?;
        let Raw::Kept(raw) = level.raw else { unreachable!("`top` read it again") };
        self.bytes -= raw.len();
        Some((level.oid, raw, level.state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{BoltError, FailureKind};
    use crate::git::TestRepo;

    /// Each of these objects is as large as all that is kept, so with the second it lets go of the first.
    #[test]
    fn what_was_let_go_is_read_again_and_has_to_be_the_same() {
        let mut test = TestRepo::new();
        let raw = |byte: u8| vec![byte; MAX_HELD_BYTES];
        let (one, two) = (test.write(ObjKind::Blob, &raw(1)), test.write(ObjKind::Blob, &raw(2)));
        let mut read_again = |kind, first: Vec<u8>| {
            let mut held = Held::new(kind);
            held.push(one, first, "one");
            held.push(two, raw(2), "two");
            assert_eq!(held.pop().map(|(oid, _, state)| (oid, state)), Some((two, "two")));
            held.top(&mut test.repo).map(|top| top.map(|(oid, raw, state)| (oid, raw.to_vec(), *state))).map_err(BoltError::from)
        };
        assert_eq!(read_again(ObjKind::Blob, raw(1)), Ok(Some((one, raw(1), "one"))));
        // One that is larger than all that is to be kept is kept as long as it is the last.
        let mut held = Held::new(ObjKind::Blob);
        held.push(one, vec![1; MAX_HELD_BYTES + 1], ());
        assert_eq!(held.pop().map(|(_, raw, ())| raw.len()), Some(MAX_HELD_BYTES + 1));
        for (kind, first) in [(ObjKind::Blob, raw(3)), (ObjKind::Tree, raw(1))] {
            let e = read_again(kind, first).unwrap_err();
            assert_eq!((e.kind(), e.objects()), (FailureKind::SeenTwice, &[one][..]), "{e}");
        }
    }
}
