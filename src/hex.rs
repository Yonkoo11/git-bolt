//! Strict lowercase hexadecimal codecs and digest-bound refname pin parsing
//! (`+b3-<52-crockford>` canonical H3 pins + read-only legacy `+blake3-<64-hex>` H1 pins).

use crate::base32::{B3_CROCKFORD_LEN, decode_crockford_32, is_lower_crockford};
use crate::canonical::{B3Digest, H3Digest};

pub const B3_PREFIX: &str = "b3-";
pub const BLAKE3_PREFIX: &str = "blake3-";
pub const BLAKE3_HEX_LEN: usize = 64;

/// A commit digest pin parsed from a refname, tag trailer, or lockfile entry.
/// Keeps canonical H3 (`+b3-<52-crockford>`) strictly type-separated from read-only
/// legacy H1 (`+blake3-<64-hex>`) so the two families can never be conflated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitDigestPin {
    /// Current canonical H3 commit digest (`+b3-<52-crockford>`, `Bolt-Commit: b3:<52-crockford>`).
    H3(H3Digest),
    /// Read-only legacy H1 commit digest (`+blake3-<64-hex>`, `Bolt-Commit: blake3:<64-hex>`).
    LegacyH1(B3Digest),
}

impl CommitDigestPin {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::H3(d) => d.as_bytes(),
            Self::LegacyH1(d) => d,
        }
    }
}

/// A tree digest pin parsed from a `Bolt-Tree:` tag trailer (`b3:<52-crockford>` vs
/// read-only legacy `blake3:<64-hex>`). Keeps v5 H3 trees strictly type-separated from
/// historical H1 trees so `git bolt id --tree` always matches `Bolt-Tree: b3:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeDigestPin {
    /// Current canonical H3 tree digest (`Bolt-Tree: b3:<52-crockford>`).
    H3(H3Digest),
    /// Read-only legacy H1 tree digest (`Bolt-Tree: blake3:<64-hex>`).
    LegacyH1(B3Digest),
}

impl TreeDigestPin {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::H3(d) => d.as_bytes(),
            Self::LegacyH1(d) => d,
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::H3(d) => format!("b3:{}", d.to_crockford()),
            Self::LegacyH1(d) => format!("blake3:{}", to_hex(d)),
        }
    }
}

impl CommitDigestPin {
    /// Format in canonical human-readable representation (`b3:<52-crockford>` or legacy `blake3:<64-hex>`).
    pub fn display(&self) -> String {
        match self {
            Self::H3(h) => format!("b3:{}", h.to_crockford()),
            Self::LegacyH1(d) => format!("blake3:{}", to_hex(d)),
        }
    }

    pub const fn as_h3(self) -> Option<H3Digest> {
        match self {
            Self::H3(h) => Some(h),
            Self::LegacyH1(_) => None,
        }
    }

    pub const fn as_legacy_h1(self) -> Option<B3Digest> {
        match self {
            Self::H3(_) => None,
            Self::LegacyH1(d) => Some(d),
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
    let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
    // Require a digit (or >= 32 non-hyphenated alnum chars) so descriptive branch names
    // like `feat/b3-cleanup` or `b3-fast-walk` are allowed while digest typos fail closed.
    if first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_alphanumeric()) && first_seg.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    payload.len() >= 32 && !payload.contains('-') && payload.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Extract a digest-bound commit pin from a refname:
/// - Current v5: `+b3-<52-crockford>` (canonical `H3`)
/// - Legacy read-only: `+blake3-<64-hex>` (historical `H1`)
///
/// Fails closed on malformed, uppercase/mixed-case, misplaced, or conflicting pins, and on
/// revision walk operators (`^`, `~`, `..`, `:`, `@{`), while allowing ordinary descriptive
/// branch names like `feat/b3-speedup` or `blake3-migrate-streaming`.
pub fn extract_digest_pin_from_refname(refname: &str) -> Result<Option<CommitDigestPin>, String> {
    let mut found: Option<CommitDigestPin> = None;
    let mut misplaced_pin = false;

    // Split while tracking the exact delimiter preceding each token so `+b3-<anything>`
    // (SemVer build-metadata pin position) always fails closed on typos.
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
                    // Only flag a mid-token match as a misplaced pin when preceded by a non-alphanumeric
                    // separator (e.g. `v5-blake3-<hex>`), allowing words like `myblake3-...`.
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

            // 2. Check current v5 `b3-` prefix (`+b3-<52-crockford>`).
            if candidate.as_bytes().get(..B3_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(B3_PREFIX.as_bytes())) {
                let payload = &candidate[B3_PREFIX.len()..];
                if pos != 0 {
                    // Only flag a mid-token match as a misplaced pin when preceded by a non-alphanumeric
                    // separator (e.g. `v5.0.0-b3-<52>`), allowing ordinary words like `web3-20240101` or `lib3-a1b2c3d4`.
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
                    let dig = H3Digest::from_bytes(decode_crockford_32(payload)?);
                    found = agree(found, Some(CommitDigestPin::H3(dig)), |_, _| format!("conflicting digest pins in refname {refname:?}"))?;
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
    use crate::base32::to_crockford_32;

    #[test]
    fn parses_b3_crockford_and_legacy_blake3_hex_pins() {
        let dig = [0x5au8; 32];
        let b3 = to_crockford_32(&dig);
        let hex = to_hex(&dig);

        assert_eq!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+b3-{b3}")).unwrap(), Some(CommitDigestPin::H3(H3Digest::from_bytes(dig))));
        assert_eq!(extract_digest_pin_from_refname(&format!("refs/tags/v4.0.0+blake3-{hex}")).unwrap(), Some(CommitDigestPin::LegacyH1(dig)));

        // Ordinary branch names must NOT be rejected.
        assert_eq!(extract_digest_pin_from_refname("refs/heads/feat/b3-speedup").unwrap(), None);
        assert_eq!(extract_digest_pin_from_refname("refs/heads/blake3-migrate-streaming").unwrap(), None);

        // Malformed / uppercase / conflicting / walk-operator pins fail closed!
        assert!(extract_digest_pin_from_refname("refs/tags/v5.0.0+b3-short").is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+B3-{b3}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0-b3-{b3}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("refs/tags/v5.0.0+b3-{b3}+blake3-{hex}")).is_err());
        assert!(extract_digest_pin_from_refname(&format!("v5.0.0+b3-{b3}~1")).is_err());
    }
}
