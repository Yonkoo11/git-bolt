//! Stamps a commit: writes a copy of it with the `bolt-links` line of this version in its header.

use super::cache::DigestCache;
use super::hash::tree_digest;
use super::stamp::Record;
use super::verify::read_commit;
use super::{ChainError, Stamp, Verifier};
use crate::canonical::{HeaderBlocks, has_signature, is_v3_stamp, join_header_body, split_header_body};
use crate::digest::B3Digest;
use crate::git::{COMPAT_FORMAT, GitOid, GitRepo, ObjKind, parse_commit};
use crate::sign;

/// Whether a stamp of this or an earlier version, which the new one takes the place of.
fn is_ours(line: &[u8]) -> bool {
    let starts = [&b"bolt-links b31 "[..], b"bolt-tree blake3 ", b"bolt-parent blake3 ", b"bolt-gitlink blake3 "];
    starts.iter().any(|start| line.starts_with(start)) || is_v3_stamp(line)
}

/// Puts a line into the header of a commit without a signature, after the `committer` field. It has to
/// be for the directory and the parents of this commit.
pub fn add_record(raw: &[u8], record: &Record) -> Result<Vec<u8>, ChainError> {
    let (tree, parents) = parse_commit(raw, record.format()).map_err(ChainError::malformed)?;
    if !record.is_for(&tree, &parents) {
        return Err(ChainError::malformed("the line is for another commit"));
    }
    if has_signature(raw) {
        return Err(ChainError::malformed("a signature would be about something else after that"));
    }
    let (header, message) = split_header_body(raw);
    let line = record.encode();
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut place = None;
    for field in HeaderBlocks::new(header).filter(|field| !field.first.is_some_and(is_ours)) {
        fields.push(field.raw);
        if field.first.is_some_and(|line| line.starts_with(b"committer ")) {
            place = Some(fields.len());
        }
    }
    let place = place.ok_or_else(|| ChainError::malformed("the commit has no `committer` field"))?;
    if message.is_none() && place == fields.len() {
        return Err(ChainError::malformed("the commit has no line end after its last field"));
    }
    fields.insert(place, line.as_bytes());
    Ok(join_header_body(&fields, message))
}

/// What came of stamping a commit.
pub(crate) enum Stamped {
    /// It has a complete stamp already.
    Before,
    /// It is signed, and was not to be signed again.
    Signed,
    /// It is signed, and could not be signed again.
    NotSignedAgain(String),
    /// The copy that has the stamp. No ref leads to it yet.
    Now { commit: GitOid, digest: B3Digest, signed_again: bool },
}

/// Writes a stamped copy of a commit without moving a ref, and returns its ID. That is the ID of the
/// commit itself if it has a complete stamp already, or is signed.
pub fn stamp_commit(repo: &mut GitRepo, commit: &GitOid) -> Result<GitOid, ChainError> {
    match Verifier::for_hook(repo, true).stamp(commit, false)? {
        Stamped::Now { commit, .. } => Ok(commit),
        Stamped::Before | Stamped::Signed | Stamped::NotSignedAgain(_) => Ok(*commit),
    }
}

impl Verifier<'_> {
    pub(crate) fn stamp(&mut self, commit: &GitOid, sign_again: bool) -> Result<Stamped, ChainError> {
        // A stamp that looks complete need not be right, and what the commit says already is checked
        // before anything is replaced.
        if self.commit(commit)?.stamp == Stamp::Verified {
            return Ok(Stamped::Before);
        }
        let raw = read_commit(self.repo, commit)?;
        let format = self.repo.object_format;
        let signed = match has_signature(&raw) {
            true if !sign_again => return Ok(Stamped::Signed),
            true => match sign::take_out(&raw, format) {
                Ok(signed) => Some(signed),
                Err(why) => return Ok(Stamped::NotSignedAgain(why)),
            },
            false => None,
        };
        let (tree, parents) = parse_commit(&raw, format).map_err(ChainError::malformed)?;
        let parents = parents.iter().map(|parent| {
            let verified = self.commit(parent)?;
            Ok((*parent, verified.digest.ok_or_else(|| ChainError::shallow(&verified.missing.unwrap_or(*parent)))?))
        });
        let parents = parents.collect::<Result<_, ChainError>>()?;
        let record = Record::new((tree, tree_digest(self.repo, &tree, &mut self.cache)?.digest), parents)?;
        let mut stamped = add_record(signed.as_ref().map_or(&raw, |signed| &signed.commit), &record)?;
        if let Some(signed) = &signed {
            match sign::sign_again(self.repo, signed, &stamped) {
                Ok(bytes) => stamped = bytes,
                Err(why) => return Ok(Stamped::NotSignedAgain(why)),
            }
        }
        let commit = write_commit(self.repo, &mut self.cache, &stamped)?;
        let verified = self.commit(&commit)?;
        match (verified.stamp, verified.digest) {
            (Stamp::Verified, Some(digest)) => Ok(Stamped::Now { commit, digest, signed_again: signed.is_some() }),
            _ => Err(ChainError::failed("the stamped commit was not found right")),
        }
    }
}

fn write_commit(repo: &mut GitRepo, cache: &mut DigestCache, raw: &[u8]) -> Result<GitOid, ChainError> {
    let commit = repo.write_object(ObjKind::Commit, raw).map_err(|why| {
        let refused = matches!(repo.setting(COMPAT_FORMAT), Ok(Some(_)));
        let because = if refused { format!(" (with {COMPAT_FORMAT} set, Git refuses stamped commits, so this one stays as it is)") } else { String::new() };
        ChainError::failed(why + &because)
    })?;
    if !cache.holds_after_stamp() {
        return Err(ChainError::failed("something else changed the repository meanwhile; try again"));
    }
    if read_commit(repo, &commit)? != raw {
        return Err(ChainError::failed("the stamped commit does not read back as it was written"));
    }
    Ok(commit)
}
