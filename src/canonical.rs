//! Canonical Git-hash-free BLAKE3 object model for `git-bolt` (`SPEC.md §2`).
//!
//! Blobs (`b3_blob`), trees (`b3_tree`), and commits (`b3_commit`) are hashed over canonical,
//! Git-hash-free, signature-free byte encodings so that adding or removing `bolt-tree` /
//! `bolt-parent` / signature headers never changes a commit's BLAKE3 ID (whereas adding a
//! `bolt-gitlink` assertion intentionally upgrades a legacy submodule entry to a `0x02` BLAKE3 entry).

use crate::hex::to_hex;
use blake3_servil_core::throughput::{TreeHasher, context_key};
use blake3_servil_core::{ContextKey, Mode, convenience, initialize};
use convenience::Hasher;
use std::cmp::Ordering;
use std::collections::HashSet;

/// 32-byte canonical BLAKE3 digest (`b3_blob`, `b3_tree`, or historical H1 `b3_commit`).
pub type B3Digest = [u8; 32];

/// 32-byte digest measured under the `git-bolt-b31` profile (`b31`).
/// Kept distinct from historical [`H3Digest`] (`b3:`) and [`B3Digest`] (`blake3:`)
/// so digest profiles can never silently cross slots at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct B31Digest([u8; 32]);

impl B31Digest {
    /// Wrap a raw 32-byte `b31` digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        crate::hex::decode_lower_hex::<32>(s).map(Self)
    }

    /// Encode this canonical `b31` digest in 52-char strict lowercase Crockford Base32.
    pub fn to_crockford(&self) -> String {
        crate::base32::to_crockford_32(&self.0)
    }

    /// Decode a 52-char strict lowercase Crockford Base32 `b31` digest.
    pub fn from_crockford(s: &str) -> Result<Self, String> {
        crate::base32::decode_crockford_32(s).map(Self)
    }
}

/// Canonical digest profile registry (`SPEC.md §0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestProfile {
    /// Current canonical profile (`b31`, `git-bolt-b31`).
    B31,
    /// Frozen 5.0/5.1 read-only profile (`b3`, `git-bolt-blake3-v3`).
    V3,
    /// Frozen 1.x-4.x read-only historical profile (`blake3`, `git-bolt-blake3-v1`).
    H1,
}

impl DigestProfile {
    /// Binary container profile ID byte (`GBIX` v3 / `GBNB` v3).
    pub const fn byte_id(self) -> u8 {
        match self {
            Self::B31 => B31_PROFILE_BYTE,
            Self::V3 => 3,
            Self::H1 => 1,
        }
    }

    pub const fn token(self) -> &'static str {
        match self {
            Self::B31 => B31_TOKEN,
            Self::V3 => LINKS_TOKEN,
            Self::H1 => HEADER_ALGO_TOKEN,
        }
    }

    pub const fn prefix(self) -> &'static str {
        match self {
            Self::B31 | Self::V3 => "b3:",
            Self::H1 => "blake3:",
        }
    }

    pub fn format_digest(self, bytes: &[u8; 32]) -> String {
        match self {
            Self::B31 => format!("b3:{}", crate::base32::to_crockford_32(bytes)),
            Self::V3 => format!("b3:{}", crate::base32::to_crockford_32_v0(bytes)),
            Self::H1 => format!("blake3:{}", to_hex(bytes)),
        }
    }
}

/// 32-byte digest measured under the frozen `git-bolt-blake3-v3` profile (H3, read-only in 6.0).
/// Kept distinct from [`B31Digest`] and [`B3Digest`] so profiles cannot silently cross slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct H3Digest([u8; 32]);

impl H3Digest {
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        crate::hex::decode_lower_hex::<32>(s).map(Self)
    }

    /// Encode this frozen v3 H3 commit digest in 52-char strict lowercase Crockford Base32 (version nibble 0).
    pub fn to_crockford(&self) -> String {
        crate::base32::to_crockford_32_v0(&self.0)
    }

    /// Decode a 52-char strict lowercase Crockford Base32 frozen v3 H3 commit digest (version nibble 0).
    pub fn from_crockford(s: &str) -> Result<Self, String> {
        crate::base32::decode_crockford_32_v0(s).map(Self)
    }
}

pub const MAX_TREE_DEPTH: usize = 4_096;
pub const SMALL_BLOB_THRESHOLD: usize = 16_384;

/// Versioned canonicalization profile identifier (`SPEC.md §0.1`).
/// Permanently mapped to the `blake3` commit-header algorithm token and the
/// exact context strings, canonical tree/commit encodings, and overlay rules in `SPEC.md`.
pub const CANONICAL_PROFILE_ID: &str = "git-bolt-blake3-v1";

/// Commit-header algorithm token mapped to [`CANONICAL_PROFILE_ID`].
pub const HEADER_ALGO_TOKEN: &str = "blake3";

/// Current canonical profile identifier (`SPEC.md §0`).
pub const B31_PROFILE_ID: &str = "git-bolt-b31";
/// Commit-header algorithm token and universal external prefix stem for `b31`.
pub const B31_TOKEN: &str = "b31";
/// Binary container profile ID byte for `b31` (`GBIX` v3 / `GBNB` v3).
/// Pairwise distinct from `H1` (`1`) and frozen `V3` (`3`).
pub const B31_PROFILE_BYTE: u8 = 4;

/// Frozen 5.0/5.1 profile (`LEGACY.md`) — read-only in 6.0.
pub const LINKS_PROFILE_ID: &str = "git-bolt-blake3-v3";
pub const LINKS_TOKEN: &str = "blake3-v3";

pub(crate) fn is_v3_links_header(line: &[u8]) -> bool {
    line.strip_prefix(b"bolt-links ").is_some_and(|rest| rest.split(|&c| c == b' ').next() == Some(LINKS_TOKEN.as_bytes()))
}

/// In `b31`, EVERY top-level `bolt-links` header block (regardless of algorithm token)
/// is omitted from canonical commit bytes so adding future tokens (`b32`, ...) never
/// alters a commit's `b31` identity.
pub(crate) fn is_any_links_header(line: &[u8]) -> bool {
    line == b"bolt-links" || line.starts_with(b"bolt-links ")
}

/// In `b31`, `gpgsig ` and any `gpgsig-<lower-alnum-hyphen> ` header block (such as
/// `gpgsig-sha256 ` or future Git hash formats) are omitted from canonical commit bytes.
pub(crate) fn is_any_gpgsig_header(line: &[u8]) -> bool {
    if line.starts_with(b"gpgsig ") {
        return true;
    }
    let Some(rest) = line.strip_prefix(b"gpgsig-") else {
        return false;
    };
    let Some(sp) = rest.iter().position(|&b| b == b' ') else {
        return false;
    };
    sp > 0 && rest[..sp].iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub const HEADER_TREE_PREFIX: &[u8] = b"bolt-tree ";
pub const HEADER_PARENT_PREFIX: &[u8] = b"bolt-parent ";
pub const HEADER_GITLINK_PREFIX: &[u8] = b"bolt-gitlink ";

// Disjoint BLAKE3_derive_key context strings (`SPEC.md §1`).
pub const CTX_FILE: &str = "git-bolt 2026-11-28 file";
pub const CTX_DIR: &str = "git-bolt 2026-11-28 directory";
pub const CTX_COMMIT: &str = "git-bolt 2026-11-28 commit";
pub const CTX_COMMIT_B31: &str = "git-bolt 2026-12-21 commit b31";

pub const GITLINK_TAG_LEGACY_SHA1: u8 = 0x01;
pub const GITLINK_TAG_BLAKE3: u8 = 0x02;
pub const GITLINK_TAG_LEGACY_SHA256: u8 = 0x03;
pub const GITLINK_TAG_B31: u8 = 0x04;

/// Prepared BLAKE3 `ContextKey`s for canonical object hashing (single-threaded).
pub struct ContextKeys {
    pub file: ContextKey,
    pub dir: ContextKey,
    pub commit: ContextKey,
    pub commit_b31: ContextKey,
}

impl Default for ContextKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextKeys {
    pub fn new() -> Self {
        initialize();
        Self { file: context_key(CTX_FILE), dir: context_key(CTX_DIR), commit: context_key(CTX_COMMIT), commit_b31: context_key(CTX_COMMIT_B31) }
    }

    #[inline]
    pub fn hash_file(&self, bytes: &[u8]) -> B3Digest {
        if bytes.len() <= SMALL_BLOB_THRESHOLD {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).on_this_core().hash(bytes).as_bytes()
        } else {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).hash(bytes).as_bytes()
        }
    }

    #[inline]
    pub fn hash_dir(&self, encoded: &[u8]) -> B3Digest {
        hash_prepared(&self.dir, encoded)
    }

    #[inline]
    pub fn hash_commit(&self, canonical_commit: &[u8]) -> B3Digest {
        hash_prepared(&self.commit, canonical_commit)
    }

    #[inline]
    pub fn hash_commit_b31(&self, canonical_commit_b31: &[u8]) -> B31Digest {
        B31Digest::from_bytes(hash_prepared(&self.commit_b31, canonical_commit_b31))
    }

    pub(crate) fn file_hasher(&self) -> Hasher {
        Hasher::new(Mode::DeriveKeyWith(&self.file), None)
    }
}

#[inline]
fn hash_prepared(key: &ContextKey, data: &[u8]) -> B3Digest {
    *convenience::hash_with(Mode::DeriveKeyWith(key), data).as_bytes()
}

/// One-shot domain-separated BLAKE3 digest.
pub fn hash_with_context_key(ctx: &str, data: &[u8]) -> B3Digest {
    initialize();
    hash_prepared(&context_key(ctx), data)
}

/// Replace ASCII/Unicode control, line/paragraph separators, zero-width, and bidirectional-formatting characters with `?` before printing.
pub fn sanitize_for_tty(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let is_unsafe = matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        );
        if ch.is_control() || is_unsafe {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Join non-empty lines of Git subprocess stderr with `" | "` before scrubbing TTY control/bidi chars.
pub(crate) fn sanitize_multiline_stderr(raw: &str) -> String {
    let joined = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" | ");
    sanitize_for_tty(&joined)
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
/// space-prefixed continuation lines per `SPEC.md §2.3`) and the exact raw slice spanning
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
        while end < rem.len() && rem.get(end + 1) == Some(&b' ') {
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

/// Return `true` iff `mode_val` is a valid Git blob mode (`S_IFREG` `100xxx` or `S_IFLNK`
/// `120xxx`, <= `0o177777`) whose Git `canon_mode()` classification agrees with `git-bolt`.
/// Rejects ambiguous modes (`0`, `644`, `10064`, `1000000`, `40755`, `160755`, ...) that
/// Git classifies as gitlinks (`160000`) or directories (`40000`) (`GHSA-7ppm-c92j-8qw4`).
pub(crate) const fn is_git_consistent_blob_mode(mode_val: u32) -> bool {
    mode_val <= 0o177777 && matches!(mode_val & 0o170000, 0o100000 | 0o120000)
}

/// Validate an octal Git tree mode string and strip leading zeros (`040000` -> `40000`).
pub fn canonicalize_mode(raw: &[u8]) -> Result<(Vec<u8>, u32), String> {
    if raw.is_empty() || !is_all_octal(raw) {
        return Err(format!("malformed tree mode {:?}", String::from_utf8_lossy(raw)));
    }
    let val = parse_octal_u32(raw).ok_or_else(|| "tree mode overflow".to_string())?;
    let trimmed = raw.iter().position(|&b| b != b'0').map(|i| &raw[i..]).unwrap_or(b"0");
    Ok((trimmed.to_vec(), val))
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

/// Format-aware gitlink target (`Sha1` `0x01`, legacy H1/H3 `0x02`, `Sha256` `0x03`, or current `b31` `0x04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitlinkTargetOid {
    LegacySha1([u8; 20]),
    Blake3(B3Digest),
    LegacySha256([u8; 32]),
    B31(B31Digest),
}

impl GitlinkTargetOid {
    fn write_tagged(&self, dst: &mut Vec<u8>) {
        let (tag, bytes): (u8, &[u8]) = match self {
            Self::LegacySha1(sha1) => (GITLINK_TAG_LEGACY_SHA1, sha1),
            Self::Blake3(b3) => (GITLINK_TAG_BLAKE3, b3),
            Self::LegacySha256(sha256) => (GITLINK_TAG_LEGACY_SHA256, sha256),
            Self::B31(b31) => (GITLINK_TAG_B31, b31.as_bytes()),
        };
        dst.push(tag);
        dst.extend_from_slice(bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalTreeTargetOid {
    Blob(B3Digest),
    Tree(B3Digest),
    Gitlink(GitlinkTargetOid),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTreeEntryOid {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub target: CanonicalTreeTargetOid,
}

impl CanonicalTreeEntryOid {
    pub fn is_dir(&self) -> bool {
        is_dir_mode(self.mode_val)
    }
}

fn validate_canonical_tree_mode(mode: &[u8], mode_val: u32, target: &CanonicalTreeTargetOid) -> Result<(), String> {
    if mode.is_empty() || mode.starts_with(b"0") || !is_all_octal(mode) {
        return Err(format!("non-canonical tree entry mode {:?}", String::from_utf8_lossy(mode)));
    }
    let mode_str = std::str::from_utf8(mode).expect("octal bytes are valid ASCII");
    let parsed = parse_octal_u32(mode).ok_or_else(|| format!("invalid octal tree mode {mode_str:?}"))?;
    if parsed != mode_val {
        return Err(format!("tree mode {:?} disagrees with mode_val {mode_val:#o}", mode_str));
    }
    match (parsed, target) {
        (0o040000, CanonicalTreeTargetOid::Tree(_)) | (0o160000, CanonicalTreeTargetOid::Gitlink(_)) => Ok(()),
        (m, CanonicalTreeTargetOid::Blob(_)) if is_git_consistent_blob_mode(m) => Ok(()),
        _ => Err(format!("tree entry mode {mode_str:?} incompatible with target kind")),
    }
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

/// Validate entry names, reject duplicates (including non-adjacent), and verify strict Git tree sort order.
pub(crate) fn validate_sorted_unique<'a>(entries: impl IntoIterator<Item = (&'a [u8], bool)>, cap: usize) -> Result<(), String> {
    let mut v = TreeOrderValidator::with_capacity(cap);
    for (name, is_dir) in entries {
        v.push(name, is_dir)?;
    }
    Ok(())
}

/// Encode format-aware sorted tree entries (`Sha1` or `Sha256`) into the canonical byte format hashed under `CTX_DIR`.
pub fn encode_canonical_tree_oid(entries: &[CanonicalTreeEntryOid]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 48);
    let mut order = TreeOrderValidator::with_capacity(entries.len());
    for e in entries {
        validate_canonical_tree_mode(&e.mode, e.mode_val, &e.target)?;
        order.push(&e.name, is_dir_mode(e.mode_val))?;
        out.extend_from_slice(&e.mode);
        out.push(b' ');
        out.extend_from_slice(&e.name);
        out.push(0);
        match e.target {
            CanonicalTreeTargetOid::Blob(id) | CanonicalTreeTargetOid::Tree(id) => out.extend_from_slice(&id),
            CanonicalTreeTargetOid::Gitlink(g) => g.write_tagged(&mut out),
        }
    }
    Ok(out)
}

const GPGSIG_PREFIXES: [&[u8]; 2] = [b"gpgsig ", b"gpgsig-sha256 "];
const MERGETAG_PREFIX: &[u8] = b"mergetag ";
/// Git's four official tag signature armor prefixes (`gpg-interface.c` `gpg_format`),
/// matched at the start of a line (exported for downstream tools like `bolt-bridge`).
pub const GIT_TAG_SIG_MARKERS: [&[u8]; 4] =
    [b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN PGP MESSAGE-----", b"-----BEGIN SIGNED MESSAGE-----", b"-----BEGIN SSH SIGNATURE-----"];
const STRIPPED_HEADER_PREFIXES: [&[u8]; 9] = [
    b"tree ",
    b"parent ",
    HEADER_TREE_PREFIX,
    HEADER_PARENT_PREFIX,
    HEADER_GITLINK_PREFIX,
    b"signet-tree ",
    b"signet-parent ",
    GPGSIG_PREFIXES[0],
    GPGSIG_PREFIXES[1],
];

fn is_stripped_commit_header(line: &[u8]) -> bool {
    STRIPPED_HEADER_PREFIXES.iter().any(|p| line.starts_with(p))
}

fn is_stripped_b31_header(line: &[u8]) -> bool {
    is_stripped_commit_header(line) || line.starts_with(MERGETAG_PREFIX) || is_any_links_header(line) || is_any_gpgsig_header(line)
}

/// Build the canonical `git-bolt-b31` `CanonicalCommit` bytes:
/// omits `tree`, `parent`, `mergetag`, all `bolt-links` (any token), all `gpgsig`/`gpgsig-*`,
/// and legacy `bolt-*`/`signet-*` headers. Cross-object-format parity with stock Git
/// `extensions.compatObjectFormat` holds for gitlink-free trees and trees whose gitlinks
/// carry asserted `b31` `g=` entries (unresolved native gitlinks stay `0x01`+20B vs `0x03`+32B).
pub fn build_canonical_commit_b31(tree_b31: &B31Digest, parent_b31s: &[B31Digest], raw_commit: &[u8]) -> Vec<u8> {
    canonical_commit_bytes(tree_b31.as_bytes(), parent_b31s.iter().map(B31Digest::as_bytes), raw_commit, DigestProfile::B31)
}

/// Build the historical `git-bolt-blake3-v1` (H1) `CanonicalCommit` bytes (frozen, read-only in 6.0).
pub fn build_canonical_commit(tree_b3: &B3Digest, parent_b3s: &[B3Digest], raw_commit: &[u8]) -> Vec<u8> {
    canonical_commit_bytes(tree_b3, parent_b3s.iter(), raw_commit, DigestProfile::H1)
}

/// Build the frozen 5.0/5.1 `git-bolt-blake3-v3` (H3) `CanonicalCommit` bytes (read-only in 6.0;
/// retains `mergetag` verbatim exactly as shipped in 5.0.0 and 5.1.0).
pub fn build_canonical_commit_v3(tree_h3: &H3Digest, parent_h3s: &[H3Digest], raw_commit: &[u8]) -> Vec<u8> {
    canonical_commit_bytes(tree_h3.as_bytes(), parent_h3s.iter().map(H3Digest::as_bytes), raw_commit, DigestProfile::V3)
}

fn canonical_commit_bytes<'a>(
    tree_b3: &B3Digest,
    parent_b3s: impl ExactSizeIterator<Item = &'a B3Digest>,
    raw_commit: &[u8],
    profile: DigestProfile,
) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);
    let parent_count = parent_b3s.len();
    let mut out = Vec::with_capacity(raw_commit.len() + 64 * (1 + parent_count));
    out.extend_from_slice(b"tree ");
    out.extend_from_slice(to_hex(tree_b3).as_bytes());
    out.push(b'\n');
    for p in parent_b3s {
        out.extend_from_slice(b"parent ");
        out.extend_from_slice(to_hex(p).as_bytes());
        out.push(b'\n');
    }
    let mut kept_any = false;
    for block in HeaderBlocks::new(header_bytes) {
        let strip = block.first.is_some_and(|line| match profile {
            DigestProfile::B31 => is_stripped_b31_header(line),
            DigestProfile::V3 => is_stripped_commit_header(line) || is_v3_links_header(line),
            DigestProfile::H1 => is_stripped_commit_header(line),
        });
        if strip {
            continue;
        }
        out.extend_from_slice(block.raw);
        out.push(b'\n');
        kept_any = true;
    }
    if let Some(body) = body_opt {
        out.push(b'\n');
        out.extend_from_slice(body);
    } else if kept_any || parent_count > 0 {
        out.pop();
    }
    out
}

/// Return `true` if `raw_commit` carries any `gpgsig` or `gpgsig-*` signature header.
pub fn has_gpgsig_header(raw_commit: &[u8]) -> bool {
    let (header_bytes, _) = split_header_body(raw_commit);
    HeaderBlocks::new(header_bytes).any(|b| b.first.is_some_and(is_any_gpgsig_header))
}

/// Return `true` if `raw_commit` carries any `mergetag ` header.
pub fn has_mergetag_header(raw_commit: &[u8]) -> bool {
    let (header_bytes, _) = split_header_body(raw_commit);
    HeaderBlocks::new(header_bytes).any(|b| b.first.is_some_and(|line| line.starts_with(MERGETAG_PREFIX)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_profile_byte_ids_are_pairwise_distinct() {
        let ids = [DigestProfile::B31.byte_id(), DigestProfile::V3.byte_id(), DigestProfile::H1.byte_id()];
        assert_eq!(ids, [4, 3, 1]);
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[0], ids[2]);
        assert_ne!(ids[1], ids[2]);
    }

    #[test]
    fn b31_bodyless_commit_pops_trailing_newline() {
        let t = B31Digest::from_bytes([0x11; 32]);
        let raw = format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000", "a".repeat(40));
        let canon = build_canonical_commit_b31(&t, &[], raw.as_bytes());
        assert!(!canon.ends_with(b"\n"), "body-less commit canonical bytes must not carry a trailing LF: {:?}", String::from_utf8_lossy(&canon));
    }
}
