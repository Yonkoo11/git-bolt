//! What is hashed for a file, a directory and a commit (`SPEC.md §3`, and `LEGACY.md` for the older
//! formats): bytes without the IDs of Git and without signatures, so that neither a stamp nor a
//! signature changes the digest of a commit. The IDs of submodules are the exception.

use crate::digest::{B3Digest, Format};
use crate::git::GitOid;
use crate::hex::to_hex;
use blake3_servil_core::throughput::{TreeHasher, context_key};
use blake3_servil_core::{ContextKey, Mode, convenience, initialize};
use convenience::Hasher;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::LazyLock;

/// Directories within directories.
pub const MAX_TREE_DEPTH: usize = if cfg!(test) { 40 } else { 4_096 };
/// Up to this size a file is hashed in one go.
pub(crate) const SMALL_FILE: usize = 16_384;

const FILE: &str = "git-bolt 2026-11-28 file";
const DIRECTORY: &str = "git-bolt 2026-11-28 directory";
const COMMIT: &str = "git-bolt 2026-12-21 commit b31";
const OLD_COMMIT: &str = "git-bolt 2026-11-28 commit";

struct Keys {
    file: ContextKey,
    directory: ContextKey,
    commit: ContextKey,
    old_commit: ContextKey,
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    initialize();
    Keys { file: context_key(FILE), directory: context_key(DIRECTORY), commit: context_key(COMMIT), old_commit: context_key(OLD_COMMIT) }
});

fn hash(key: &ContextKey, data: &[u8]) -> B3Digest {
    *convenience::hash_with(Mode::DeriveKeyWith(key), data).as_bytes()
}

pub fn hash_file(content: &[u8]) -> B3Digest {
    let hasher = TreeHasher::new(Mode::DeriveKeyWith(&KEYS.file));
    if content.len() <= SMALL_FILE { *hasher.on_this_core().hash(content).as_bytes() } else { *hasher.hash(content).as_bytes() }
}

/// Hashes what [`canonical_tree`] returns.
pub fn hash_directory(canonical: &[u8]) -> B3Digest {
    hash(&KEYS.directory, canonical)
}

/// Hashes what [`canonical_commit`] returns.
pub fn hash_commit(format: Format, canonical: &[u8]) -> B3Digest {
    hash(if format == Format::B31 { &KEYS.commit } else { &KEYS.old_commit }, canonical)
}

pub(crate) fn file_hasher() -> Hasher {
    Hasher::new(Mode::DeriveKeyWith(&KEYS.file), None)
}

pub(crate) fn directory_hasher() -> Hasher {
    Hasher::new(Mode::DeriveKeyWith(&KEYS.directory), None)
}

/// For the files of `git-bolt`'s own, each with a context of its own.
pub fn hash_with_context(context: &str, data: &[u8]) -> B3Digest {
    initialize();
    hash(&context_key(context), data)
}

/// Split raw commit bytes at the first `\n\n` into `(header_bytes, Some(body_bytes))`,
/// or `(raw, None)` if `\n\n` is absent.
pub fn split_header_body(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match raw.windows(2).position(|w| w == b"\n\n") {
        Some(pos) => (&raw[..pos], Some(&raw[pos + 2..])),
        None => (raw, None),
    }
}

/// One logical Git commit header block: its opening line (`None` for leading orphan
/// space-prefixed continuation lines per `SPEC.md §3.3`) and the exact raw slice spanning
/// that line plus any immediately following space-prefixed continuation lines.
pub(crate) struct HeaderBlock<'a> {
    pub(crate) first: Option<&'a [u8]>,
    pub(crate) raw: &'a [u8],
}

/// Zero-allocation streaming iterator over logical header blocks in `header_bytes`,
/// matching `header_bytes.split(|&b| b == b'\n')` line boundaries verbatim (including
/// empty `header_bytes`, trailing `\n`, and leading orphan continuations).
pub(crate) struct HeaderBlocks<'a> {
    remaining: Option<&'a [u8]>,
}

impl<'a> HeaderBlocks<'a> {
    pub(crate) fn new(header_bytes: &'a [u8]) -> Self {
        Self { remaining: Some(header_bytes) }
    }
}

impl<'a> Iterator for HeaderBlocks<'a> {
    type Item = HeaderBlock<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let rem = self.remaining?;
        let first_end = rem.iter().position(|&b| b == b'\n').unwrap_or(rem.len());
        let first = (!rem[..first_end].starts_with(b" ")).then_some(&rem[..first_end]);
        let mut end = first_end;
        while rem.get(end + 1) == Some(&b' ') {
            end = rem[end + 1..].iter().position(|&b| b == b'\n').map_or(rem.len(), |rel| end + 1 + rel);
        }
        self.remaining = (end < rem.len()).then(|| &rem[end + 1..]);
        Some(HeaderBlock { first, raw: &rem[..end] })
    }
}

/// Reassemble raw commit header chunks (joined with `\n`) and optional body (after `\n\n`).
pub(crate) fn join_header_body<T: AsRef<[u8]>>(chunks: &[T], body: Option<&[u8]>) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.as_ref().len() + 1).sum::<usize>() + body.map_or(0, |b| b.len() + 2);
    let mut out = Vec::with_capacity(total);
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(chunk.as_ref());
    }
    if let Some(b) = body {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(b);
    }
    out
}

pub(crate) const fn is_dir_mode(mode_val: u32) -> bool {
    mode_val == 0o040000
}

fn is_all_octal(raw: &[u8]) -> bool {
    raw.iter().all(|&b| matches!(b, b'0'..=b'7'))
}

fn parse_octal_u32(raw: &[u8]) -> Option<u32> {
    raw.iter().try_fold(0u32, |acc, &b| acc.checked_mul(8)?.checked_add(u32::from(b - b'0')))
}

/// Whether this is the mode of a file or of a symbolic link, for Git too. It takes others, like `644` or `1000000`,
/// for a submodule, and `40755` for a directory (GHSA-7ppm-c92j-8qw4).
pub(crate) const fn is_git_consistent_blob_mode(mode_val: u32) -> bool {
    matches!(mode_val, 0o100000..=0o107777 | 0o120000..=0o127777)
}

/// Validate an octal Git tree mode string and strip leading zeros (`040000` -> `40000`).
pub fn canonicalize_mode(raw: &[u8]) -> Result<(&[u8], u32), String> {
    if raw.is_empty() || !is_all_octal(raw) {
        return Err(format!("malformed tree mode {:?}", String::from_utf8_lossy(raw)));
    }
    let val = parse_octal_u32(raw).ok_or_else(|| "tree mode overflow".to_string())?;
    Ok((raw.iter().position(|&b| b != b'0').map_or(b"0", |i| &raw[i..]), val))
}

/// Reject empty, `.`, `..`, `/`, or NUL bytes in a single tree entry name.
pub fn validate_tree_entry_name(name: &[u8]) -> Result<(), String> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(format!("invalid tree entry name {:?}", String::from_utf8_lossy(name)));
    }
    Ok(())
}

/// Canonical Git tree sort order (directories sort as if suffixed with `/`).
pub fn git_tree_name_cmp(a_name: &[u8], a_is_dir: bool, b_name: &[u8], b_is_dir: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {
            let ca = a_name.get(min_len).copied().or(if a_is_dir { Some(b'/') } else { None });
            let cb = b_name.get(min_len).copied().or(if b_is_dir { Some(b'/') } else { None });
            ca.cmp(&cb)
        }
        other => other,
    }
}

/// What stands for the content of an entry in a canonical tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    File(B3Digest),
    Directory(B3Digest),
    /// The ID of the commit of a submodule.
    Submodule(GitOid),
    /// Its digest. Only the two older formats have this.
    OldSubmodule(B3Digest),
}

/// An entry of a directory: its mode without zeros in front, its name, and what is in it.
pub type TreeEntry<'a> = (&'a [u8], &'a [u8], Target);

fn check_mode(mode: &[u8], target: &Target) -> Result<(), String> {
    let (canonical, value) = canonicalize_mode(mode)?;
    let fits = match target {
        Target::File(_) => is_git_consistent_blob_mode(value),
        Target::Directory(_) => is_dir_mode(value),
        Target::Submodule(_) | Target::OldSubmodule(_) => value == 0o160000,
    };
    if canonical == mode && fits { Ok(()) } else { Err(format!("the mode {:?} is not one for this entry", String::from_utf8_lossy(mode))) }
}

/// Incremental per-entry tree-name, non-adjacent duplicate, and strict Git tree sort-order validator.
pub(crate) struct TreeOrderValidator<'a> {
    seen_names: HashSet<&'a [u8]>,
    prev: Option<(&'a [u8], bool)>,
}

impl<'a> TreeOrderValidator<'a> {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self { seen_names: HashSet::with_capacity(cap), prev: None }
    }

    pub(crate) fn push(&mut self, name: &'a [u8], is_dir: bool) -> Result<(), String> {
        validate_tree_entry_name(name)?;
        if !self.seen_names.insert(name) {
            return Err(format!("duplicate tree entry {:?}", String::from_utf8_lossy(name)));
        }
        if let Some((prev_name, prev_is_dir)) = self.prev
            && git_tree_name_cmp(prev_name, prev_is_dir, name, is_dir) != Ordering::Less
        {
            return Err(format!("unsorted tree entries: {:?} >= {:?}", String::from_utf8_lossy(prev_name), String::from_utf8_lossy(name)));
        }
        self.prev = Some((name, is_dir));
        Ok(())
    }
}

/// The bytes that are hashed for a directory. The entries have to be in Git's order.
pub fn canonical_tree(entries: &[TreeEntry<'_>]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 48);
    let mut order = TreeOrderValidator::with_capacity(entries.len());
    for (mode, name, target) in entries {
        check_mode(mode, target)?;
        order.push(name, matches!(target, Target::Directory(_)))?;
        encode_tree_entry(&mut out, mode, name, target);
    }
    Ok(out)
}

/// Appends one entry, whose mode, name and order have been checked, to a canonical tree.
pub(crate) fn encode_tree_entry(out: &mut Vec<u8>, mode: &[u8], name: &[u8], target: &Target) {
    out.extend_from_slice(mode);
    out.push(b' ');
    out.extend_from_slice(name);
    out.push(0);
    let (tag, content): (Option<u8>, &[u8]) = match target {
        Target::File(digest) | Target::Directory(digest) => (None, digest),
        Target::Submodule(GitOid::Sha1(id)) => (Some(1), id),
        Target::OldSubmodule(digest) => (Some(2), digest),
        Target::Submodule(GitOid::Sha256(id)) => (Some(3), id),
    };
    out.extend(tag);
    out.extend_from_slice(content);
}

/// The lines that begin the signature of a tag, in Git (`gpg-interface.c`).
pub const GIT_TAG_SIG_MARKERS: [&[u8]; 4] =
    [b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN PGP MESSAGE-----", b"-----BEGIN SIGNED MESSAGE-----", b"-----BEGIN SSH SIGNATURE-----"];

/// `gpgsig`, or `gpgsig-<name>` for the ID of the commit in another format.
fn is_signature(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"gpgsig") else { return false };
    let name = rest.split(|&b| b == b' ').next().unwrap_or_default();
    let is_name = |name: &[u8]| !name.is_empty() && name.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    rest.len() > name.len() && (name.is_empty() || name.strip_prefix(b"-").is_some_and(is_name))
}

/// Whether the digest of a commit leaves out a field, or has the digests of the directory and of the
/// parents in its place.
fn is_left_out(line: &[u8], format: Format) -> bool {
    let is_one_of = |fields: &[&str]| fields.iter().any(|field| line.starts_with(field.as_bytes()));
    if is_one_of(&["tree ", "parent ", "bolt-tree ", "bolt-parent ", "bolt-gitlink "]) {
        return true;
    }
    match format {
        Format::B31 => is_one_of(&["mergetag ", "bolt-links "]) || is_signature(line),
        Format::V3 | Format::H1 => is_one_of(&["gpgsig ", "gpgsig-sha256 ", "signet-tree ", "signet-parent "]) || format == Format::V3 && is_v3_stamp(line),
    }
}

/// Whether this is a stamp of version 3, 4 or 5.
pub(crate) fn is_v3_stamp(line: &[u8]) -> bool {
    line.strip_prefix(b"bolt-links blake3-v3").is_some_and(|rest| rest.is_empty() || rest.starts_with(b" "))
}

/// The bytes that are hashed for a commit.
pub fn canonical_commit(format: Format, tree: &B3Digest, parents: &[B3Digest], raw: &[u8]) -> Vec<u8> {
    let (header, message) = split_header_body(raw);
    let mut out = Vec::with_capacity(raw.len() + 72 * (1 + parents.len()));
    let mut line = |field: &str, digest: &B3Digest| {
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(to_hex(digest).as_bytes());
        out.push(b'\n');
    };
    line("tree ", tree);
    parents.iter().for_each(|digest| line("parent ", digest));
    let mut only_tree = parents.is_empty();
    for field in HeaderBlocks::new(header) {
        if !field.first.is_some_and(|line| is_left_out(line, format)) {
            out.extend_from_slice(field.raw);
            out.push(b'\n');
            only_tree = false;
        }
    }
    if let Some(message) = message {
        out.push(b'\n');
        out.extend_from_slice(message);
    } else if format == Format::B31 || !only_tree {
        // The two older formats leave the line end after a lone `tree` line.
        out.pop();
    }
    out
}

/// Whether a commit is signed. That says nothing about whether the signature is good.
pub fn has_signature(raw: &[u8]) -> bool {
    HeaderBlocks::new(split_header_body(raw).0).any(|field| field.first.is_some_and(is_signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_without_a_message_ends_as_it_does_in_git() {
        let canonical = |raw: &str| canonical_commit(Format::B31, &[0x11; 32], &[], raw.as_bytes());
        let tree = format!("tree {}", "a".repeat(40));
        // With or without a last line end, these are two commits, so they need two digests.
        assert_eq!(canonical(&tree), format!("tree {}", "11".repeat(32)).as_bytes());
        assert_eq!(canonical(&format!("{tree}\n")), format!("tree {}\n", "11".repeat(32)).as_bytes());
        assert_eq!(canonical(&format!("{tree}\ngpgsig x")), canonical(&tree));
        let rest = "author A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000";
        assert_eq!(canonical(&format!("{tree}\n{rest}")), format!("tree {}\n{rest}", "11".repeat(32)).as_bytes());
    }

    #[test]
    fn signatures_are_known_by_their_name() {
        for (line, is_one) in [
            ("gpgsig x", true),
            ("gpgsig ", true),
            ("gpgsig-sha256 x", true),
            ("gpgsig-b-31 x", true),
            ("gpgsig", false),
            ("gpgsig- x", false),
            ("gpgsig-SHA x", false),
            ("gpgsig-sha256", false),
            ("gpgsigs x", false),
        ] {
            assert_eq!(is_signature(line.as_bytes()), is_one, "{line}");
        }
    }

    #[test]
    fn a_mode_is_octal_and_loses_the_zeros_in_front() {
        for (raw, canonical, value) in [("100644", "100644", 0o100644), ("0040000", "40000", 0o40000), ("000", "0", 0)] {
            assert_eq!(canonicalize_mode(raw.as_bytes()), Ok((canonical.as_bytes(), value)));
        }
        for wrong in ["", "8", "10064x", "-1", " 100644", "777777777777"] {
            assert!(canonicalize_mode(wrong.as_bytes()).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_canonical_tree_has_only_entries_that_git_can_have() {
        let digest = [7; 32];
        let file = |mode: &'static str, name: &'static str| -> TreeEntry<'static> { (mode.as_bytes(), name.as_bytes(), Target::File(digest)) };
        assert!(canonical_tree(&[file("100644", "a"), file("120000", "b"), (b"40000", b"c", Target::Directory(digest))]).is_ok());
        let wrong: [&[TreeEntry<'_>]; 10] = [
            &[file("0100644", "a")],
            &[file("1100644", "a")],
            &[file("", "a")],
            &[file("100644", "a\0b")],
            &[file("40000", "a")],
            &[file("160000", "a")],
            &[file("100644", "b"), file("100644", "a")],
            &[file("100644", "a"), file("100644", "a")],
            &[file("100644", "..")],
            &[(b"100644", b"a", Target::Directory(digest))],
        ];
        for entries in wrong {
            assert!(canonical_tree(entries).is_err(), "{entries:?}");
        }
    }
}
