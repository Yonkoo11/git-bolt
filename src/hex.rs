//! Strict lowercase hexadecimal codecs and digest-bound refname pin parsing.
//!
//! Digest-bound tags always use the brand-stable `+b3-<52-crockford>` form, where
//! the 4 trailing bits of char #52 identify the format version directly:
//! - `v = 1` (final char `'1'` or `'h'`): canonical `6.0.0+` (`b31`).
//! - `v = 0` (final char `'0'` or `'g'`): read-only frozen Dec 20 `5.0`/`5.1` (`v3`).
//! Historical `+blake3-<64-hex>` (`H1`) pins remain verifiable read-only in `6.x`.

use crate::base32::{B3_CROCKFORD_LEN, B3_FORMAT_V0, B3_FORMAT_V1, decode_crockford_32_any, is_lower_crockford};
use crate::canonical::{B3Digest, B31Digest, DigestProfile, H3Digest};

pub const B3_PREFIX: &str = "b3-";
pub const BLAKE3_PREFIX: &str = "blake3-";
pub const BLAKE3_HEX_LEN: usize = 64;

/// A commit digest pin parsed from a refname, tag trailer, or lockfile entry.
/// Keeps `b31` (v1, ending `'1'`/`'h'`), frozen `v3` (v0, ending `'0'`/`'g'`),
/// and legacy `H1` (`blake3:<64-hex>`) strictly type-separated at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitDigestPin {
    /// Current canonical `b31` commit digest (version nibble `1`, final char `'1'`/`'h'`).
    B31(B31Digest),
    /// Frozen Dec 20 `5.0`/`5.1` read-only `H3` commit digest (version nibble `0`, final char `'0'`/`'g'`).
    H3(H3Digest),
    /// Read-only legacy `H1` commit digest (`+blake3-<64-hex>`, `Bolt-Commit: blake3:<64-hex>`).
    LegacyH1(B3Digest),
}

impl CommitDigestPin {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::B31(d) => d.as_bytes(),
            Self::H3(d) => d.as_bytes(),
            Self::LegacyH1(d) => d,
        }
    }

    pub const fn profile(self) -> DigestProfile {
        match self {
            Self::B31(_) => DigestProfile::B31,
            Self::H3(_) => DigestProfile::V3,
            Self::LegacyH1(_) => DigestProfile::H1,
        }
    }

    /// Format in canonical user-facing representation (`b3:<52>` or `blake3:<64-hex>`).
    pub fn display(&self) -> String {
        match self {
            Self::B31(d) => format!("b3:{}", d.to_crockford()),
            Self::H3(h) => format!("b3:{}", h.to_crockford()),
            Self::LegacyH1(d) => format!("blake3:{}", to_hex(d)),
        }
    }

    pub const fn as_b31(self) -> Option<B31Digest> {
        match self {
            Self::B31(d) => Some(d),
            _ => None,
        }
    }

    pub const fn as_h3(self) -> Option<H3Digest> {
        match self {
            Self::H3(h) => Some(h),
            _ => None,
        }
    }

    pub const fn as_legacy_h1(self) -> Option<B3Digest> {
        match self {
            Self::LegacyH1(d) => Some(d),
            _ => None,
        }
    }
}

/// A tree digest pin parsed from a `Bolt-Tree:` tag trailer (`b3:<52>` v1/v0 or `blake3:<64-hex>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeDigestPin {
    /// Current canonical `b31` tree digest (version nibble `1`, final char `'1'`/`'h'`).
    B31(B31Digest),
    /// Frozen Dec 20 `5.0`/`5.1` read-only `H3` tree digest (version nibble `0`, final char `'0'`/`'g'`).
    H3(H3Digest),
    /// Read-only legacy `H1` tree digest (`Bolt-Tree: blake3:<64-hex>`).
    LegacyH1(B3Digest),
}

impl TreeDigestPin {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::B31(d) => d.as_bytes(),
            Self::H3(d) => d.as_bytes(),
            Self::LegacyH1(d) => d,
        }
    }

    pub const fn profile(self) -> DigestProfile {
        match self {
            Self::B31(_) => DigestProfile::B31,
            Self::H3(_) => DigestProfile::V3,
            Self::LegacyH1(_) => DigestProfile::H1,
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::B31(d) => format!("b3:{}", d.to_crockford()),
            Self::H3(d) => format!("b3:{}", d.to_crockford()),
            Self::LegacyH1(d) => format!("blake3:{}", to_hex(d)),
        }
    }
}

/// True iff every byte in `s` is lowercase ASCII hexadecimal (`0-9`, `a-f`).
pub fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![0u8; bytes.len() * 2];
    for (dst, &b) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        dst[0] = HEX[(b >> 4) as usize];
        dst[1] = HEX[(b & 0xf) as usize];
    }
    String::from_utf8(out).expect("HEX lookup table produces valid ASCII")
}

pub fn decode_lower_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!("expected {} lowercase hex chars, got {}", 2 * N, s.len()));
    }
    let nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(format!("invalid lowercase hex character {:?}", c as char)),
        }
    };
    let mut out = [0u8; N];
    for (dst, &[hi, lo]) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Ok(out)
}

/// Combine two independent optional expectations: equal values agree; distinct values fail.
pub fn agree<T: Eq>(a: Option<T>, b: Option<T>, on_conflict: impl FnOnce(&T, &T) -> String) -> Result<Option<T>, String> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(on_conflict(&x, &y)),
        (Some(x), _) => Ok(Some(x)),
        (None, y) => Ok(y),
    }
}

fn looks_like_hex_pin(payload: &str) -> bool {
    if let Some(after_v) = payload.strip_prefix(['v', 'V']) {
        let digits = after_v.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0
            && let Some(rest) = after_v[digits..].strip_prefix('-')
        {
            let rest = rest.trim_start_matches('-');
            let seg = rest.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
            if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
                return true;
            }
        }
    }
    let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
    if first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    payload.split(['~', '^', '@', ':', '-']).any(|seg| seg.len() >= 40 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_hex_pin_shaped(payload: &str) -> bool {
    payload.len() == BLAKE3_HEX_LEN || looks_like_hex_pin(payload) || (payload.len() >= 40 && !payload.contains('-'))
}

fn looks_like_b3_pin(payload: &str) -> bool {
    if payload.len() == B3_CROCKFORD_LEN && !payload.contains('-') {
        return true;
    }
    // Only treat non-`+` tokens as digest typos when plausibly digest-length (>= 40 alnum chars)
    // so descriptive branch names like `refs/heads/b3-20260401`, `refs/heads/b3-migration2`,
    // or `refs/heads/release-b3-migration2` are never rejected.
    payload.len() >= 40 && !payload.contains('-') && payload.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Decode a `b3` 52-char lowercase Crockford Base32 digest into a typed `CommitDigestPin`
/// using the 4-bit format version nibble in char #52 (`v1` -> `B31`, `v0` -> frozen `H3`).
pub fn decode_b3_commit_pin(payload: &str) -> Result<CommitDigestPin, String> {
    let (dig, ver) = decode_crockford_32_any(payload)?;
    match ver {
        B3_FORMAT_V1 => Ok(CommitDigestPin::B31(B31Digest::from_bytes(dig))),
        B3_FORMAT_V0 => Ok(CommitDigestPin::H3(H3Digest::from_bytes(dig))),
        other => Err(format!("unsupported b3 format version {other} in digest {payload:?}")),
    }
}

/// Decode a `b3` 52-char lowercase Crockford Base32 digest into a typed `TreeDigestPin`
/// using the 4-bit format version nibble in char #52 (`v1` -> `B31`, `v0` -> frozen `H3`).
pub fn decode_b3_tree_pin(payload: &str) -> Result<TreeDigestPin, String> {
    let (dig, ver) = decode_crockford_32_any(payload)?;
    match ver {
        B3_FORMAT_V1 => Ok(TreeDigestPin::B31(B31Digest::from_bytes(dig))),
        B3_FORMAT_V0 => Ok(TreeDigestPin::H3(H3Digest::from_bytes(dig))),
        other => Err(format!("unsupported b3 format version {other} in digest {payload:?}")),
    }
}

/// Extract a digest-bound commit pin from a refname:
/// - Brand-stable canonical tag syntax: `+b3-<52-crockford>` (char #52 version nibble dispatches
///   `v1` -> `B31` and read-only `v0` -> frozen `5.0`/`5.1` `H3` deterministically in O(1)).
/// - Legacy read-only `H1`: `+blake3-<64-hex>` (historical 1.x-4.x `H1`).
///
/// Fails closed on malformed, uppercase/mixed-case, or conflicting pins, and on revision
/// walk operators (`^`, `~`, `..`, `:`, `@{`).
pub fn extract_digest_pin_from_refname(refname: &str) -> Result<Option<CommitDigestPin>, String> {
    let mut found: Option<CommitDigestPin> = None;
    let mut misplaced_pin = false;

    let mut seg_start = 0usize;
    let bytes = refname.as_bytes();
    while seg_start <= bytes.len() {
        let delim = if seg_start == 0 { None } else { Some(bytes[seg_start - 1]) };
        let seg_end = bytes[seg_start..].iter().position(|&b| matches!(b, b'/' | b'.' | b'+')).map_or(bytes.len(), |i| seg_start + i);
        let token = &refname[seg_start..seg_end];
        let after_plus = delim == Some(b'+');

        for (pos, _) in token.match_indices(['b', 'B']) {
            let candidate = &token[pos..];

            // 1. Check legacy `blake3-` prefix first.
            if candidate.as_bytes().get(..BLAKE3_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(BLAKE3_PREFIX.as_bytes())) {
                let payload = &candidate[BLAKE3_PREFIX.len()..];
                if pos != 0 {
                    if !token.as_bytes()[pos - 1].is_ascii_alphanumeric() {
                        misplaced_pin |= looks_like_hex_pin(payload);
                    }
                    continue;
                }
                if !candidate.starts_with(BLAKE3_PREFIX) {
                    if is_hex_pin_shaped(payload) || after_plus {
                        return Err(format!("non-lowercase blake3 digest pin prefix in token {token:?}"));
                    }
                    continue;
                }
                if payload.len() == BLAKE3_HEX_LEN {
                    let dig = decode_lower_hex::<32>(payload)?;
                    found = agree(found, Some(CommitDigestPin::LegacyH1(dig)), |_, _| format!("conflicting digest pins in refname {refname:?}"))?;
                } else if after_plus || is_hex_pin_shaped(payload) {
                    return Err(format!("malformed blake3 digest pin token {token:?}"));
                }
                continue;
            }

            // 2. Check legacy frozen v3 `b3-` prefix (`+b3-<52-crockford>`).
            if candidate.as_bytes().get(..B3_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(B3_PREFIX.as_bytes())) {
                let payload = &candidate[B3_PREFIX.len()..];
                if pos != 0 {
                    if !token.as_bytes()[pos - 1].is_ascii_alphanumeric() {
                        misplaced_pin |= looks_like_b3_pin(payload);
                    }
                    continue;
                }
                if !candidate.starts_with(B3_PREFIX) {
                    if after_plus || looks_like_b3_pin(payload) {
                        return Err(format!("non-lowercase b3 digest pin prefix in token {token:?}"));
                    }
                    continue;
                }
                if payload.len() == B3_CROCKFORD_LEN && is_lower_crockford(payload) {
                    let pin = decode_b3_commit_pin(payload)?;
                    found = agree(found, Some(pin), |_, _| format!("conflicting digest pins in refname {refname:?}"))?;
                } else if after_plus || looks_like_b3_pin(payload) {
                    return Err(format!("malformed b3 digest pin token {token:?} (expected 52 lowercase Crockford Base32 chars)"));
                }
            }
        }

        if seg_end == bytes.len() {
            break;
        }
        seg_start = seg_end + 1;
    }

    if misplaced_pin {
        return Err(format!("malformed digest pin not at a '+', '/', or '.' boundary in refname {refname:?}"));
    }
    if found.is_some() && (refname.contains('^') || refname.contains('~') || refname.contains("..") || refname.contains(':') || refname.contains("@{")) {
        return Err(format!("ambiguous revision walk operator on digest-bound ref {refname:?}"));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base32::{to_crockford_32, to_crockford_32_v0};

    #[test]
    fn parses_versioned_b3_crockford_and_legacy_blake3_hex_pins() {
        let dig = [0x5au8; 32];
        let b3_v1 = to_crockford_32(&dig);
        let b3_v0 = to_crockford_32_v0(&dig);
        let hex = to_hex(&dig);

        assert_eq!(extract_digest_pin_from_refname(&format!("refs/tags/v6.0.0+b3-{b3_v1}")).unwrap(), Some(CommitDigestPin::B31(B31Digest::from_bytes(dig))));
        assert_eq!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+b3-{b3_v0}")).unwrap(), Some(CommitDigestPin::H3(H3Digest::from_bytes(dig))));
        assert_eq!(extract_digest_pin_from_refname(&format!("refs/tags/v4.0.0+blake3-{hex}")).unwrap(), Some(CommitDigestPin::LegacyH1(dig)));

        // Ordinary branch names must NOT be rejected.
        assert_eq!(extract_digest_pin_from_refname("refs/heads/b31-20260401").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/b3-20260401").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/b3-migration2").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/release-b3-migration2").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/feat/b3-speedup").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/blake3-migrate-streaming").unwrap(), None);

        // Malformed / uppercase / unsupported-version / conflicting / walk-operator pins fail closed!
        let b3_v2 = crate::base32::to_crockford_32_version(&dig, 2);
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v9.0.0+b3-{b3_v2}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v6.0.0+b3-{b3_v1}+b3-{b3_v0}")).is_err());
        assert!(extract_digest_pin_from_refname("refs/tags/v5.0.0+b3-short").is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+B3-{b3_v1}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0-b3-{b3_v1}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+b3-{b3_v1}+blake3-{hex}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("v5.0.0+b3-{b3_v1}~1")).is_err());
    }
}
