//! Strict canonical lowercase Crockford Base32 (`0-9a-hjkmnp-tv-z`) for 256-bit BLAKE3 digests
//! with a **4-bit format version nibble** in the trailing unused bits of char #52.
//!
//! Encoding 256 bits (32 bytes) MSB-first produces 52 symbols (`52 * 5 = 260` bits):
//! - Bits `0..256`: raw 32-byte digest in big-endian bit order.
//! - Bits `256..260` (low 4 bits of char #52): 4-bit format version (`0..=15`).
//!   - `v = 0` (`0b0000`, char #52 is `'0'` or `'g'`): frozen Dec 20 `5.0`/`5.1` (`blake3-v3`, `H3`).
//!   - `v = 1` (`0b0001`, char #52 is `'1'` or `'h'`): canonical `6.0.0+` (`b31`, omits `mergetag`).
//!
//! Every `b3:` digest string — including lightweight `+b3-<52>` tags, URLs, and pasted IDs — is
//! therefore self-versioning with zero extra characters, while remaining a strict bijection
//! (no uppercase, no `i`/`l`/`o`/`u`, no hyphens, no `=` padding).
//!
//! Because `'0'..'9' < 'a'..'z'` in ASCII matches values `0..31` monotonically, lexicographic
//! order on encoded strings equals `(digest, version)` order.

/// 32-character lowercase Crockford Base32 alphabet (omits `i`, `l`, `o`, `u`).
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Exact encoded length of a 256-bit (32-byte) digest + 4-bit version nibble in Crockford Base32.
pub const B3_CROCKFORD_LEN: usize = 52;

/// Frozen Dec 20 `5.0`/`5.1` (`blake3-v3`, `H3`) 4-bit format version nibble (`'0'`/`'g'`).
pub const B3_FORMAT_V0: u8 = 0;

/// Canonical `6.0.0+` (`b31`, omits `mergetag`) 4-bit format version nibble (`'1'`/`'h'`).
pub const B3_FORMAT_V1: u8 = 1;

const INVALID: u8 = 0xff;

/// Compile-time ASCII -> 5-bit lookup table for strict lowercase Crockford Base32.
const DECODE_TABLE: [u8; 128] = {
    let mut t = [INVALID; 128];
    let mut i = 0;
    while i < 32 {
        t[CROCKFORD_ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// Decode one ASCII byte strictly in lowercase Crockford Base32 (`0-9a-hjkmnp-tv-z`).
#[inline]
pub fn decode_crockford_char(b: u8) -> Result<u8, String> {
    let val = if b < 128 { DECODE_TABLE[b as usize] } else { INVALID };
    if val == INVALID {
        return Err(format!("invalid lowercase Crockford Base32 character {:?}", b as char));
    }
    Ok(val)
}

/// True iff every byte in `s` belongs to the strict lowercase Crockford Base32 alphabet.
pub fn is_lower_crockford(s: &str) -> bool {
    s.bytes().all(|b| b < 128 && DECODE_TABLE[b as usize] != INVALID)
}

/// Encode a 32-byte digest and 4-bit format version (`0..=15`) into 52 strict lowercase
/// Crockford Base32 characters.
pub fn to_crockford_32_version(bytes: &[u8; 32], version: u8) -> String {
    assert!(version < 16, "b3 format version nibble must fit in 4 bits (0..=15)");
    let mut out = [0u8; B3_CROCKFORD_LEN];
    let mut bit_buf: u16 = 0;
    let mut bits: u8 = 0;
    let mut out_idx = 0usize;
    for &b in bytes {
        bit_buf = (bit_buf << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let sym = ((bit_buf >> bits) & 0x1f) as usize;
            out[out_idx] = CROCKFORD_ALPHABET[sym];
            out_idx += 1;
        }
    }
    // 256 % 5 == 1 bit remaining; low 4 bits of char #52 carry the format version nibble.
    debug_assert_eq!(bits, 1);
    debug_assert_eq!(out_idx, B3_CROCKFORD_LEN - 1);
    let last_sym = (((bit_buf & 0x01) << 4) | u16::from(version & 0x0f)) as usize;
    out[out_idx] = CROCKFORD_ALPHABET[last_sym];
    String::from_utf8(out.to_vec()).expect("CROCKFORD_ALPHABET produces valid ASCII")
}

/// Encode a canonical `6.0.0+` (`b31`, format version `1`) digest (final char `'1'` or `'h'`).
pub fn to_crockford_32(bytes: &[u8; 32]) -> String {
    to_crockford_32_version(bytes, B3_FORMAT_V1)
}

/// Encode a frozen Dec 20 `5.0`/`5.1` (`blake3-v3`, format version `0`) digest (final char `'0'` or `'g'`).
pub fn to_crockford_32_v0(bytes: &[u8; 32]) -> String {
    to_crockford_32_version(bytes, B3_FORMAT_V0)
}

/// Decode a strict 52-char lowercase Crockford Base32 string into `([u8; 32], version_nibble)`.
/// Rejects wrong lengths and non-Crockford characters (including uppercase, `i/l/o/u`, `-`).
pub fn decode_crockford_32_any(s: &str) -> Result<([u8; 32], u8), String> {
    if s.len() != B3_CROCKFORD_LEN {
        return Err(format!("expected {B3_CROCKFORD_LEN} lowercase Crockford Base32 chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    let mut bit_buf: u16 = 0;
    let mut bits: u8 = 0;
    let mut out_idx = 0usize;
    let mut version = 0u8;
    for (idx, b) in s.bytes().enumerate() {
        let sym = decode_crockford_char(b)?;
        if idx + 1 == B3_CROCKFORD_LEN {
            version = sym & 0x0f;
            // Take only the single remaining MSB bit from the 52nd character.
            bit_buf = (bit_buf << 1) | u16::from(sym >> 4);
            bits += 1;
        } else {
            bit_buf = (bit_buf << 5) | u16::from(sym);
            bits += 5;
        }
        if bits >= 8 {
            bits -= 8;
            out[out_idx] = ((bit_buf >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    debug_assert_eq!(bits, 0);
    debug_assert_eq!(out_idx, 32);
    Ok((out, version))
}

/// Decode a strict 52-char lowercase Crockford Base32 string requiring format version `expected` (`0..=15`).
pub fn decode_crockford_32_version(s: &str, expected: u8) -> Result<[u8; 32], String> {
    if expected >= 16 {
        return Err(format!("invalid expected b3 format version {expected} (must fit in 4 bits: 0..=15)"));
    }
    let (bytes, ver) = decode_crockford_32_any(s)?;
    if ver != expected {
        let c0 = CROCKFORD_ALPHABET[expected as usize] as char;
        let c1 = CROCKFORD_ALPHABET[(expected | 0x10) as usize] as char;
        let last = s.as_bytes()[B3_CROCKFORD_LEN - 1] as char;
        return if ver == B3_FORMAT_V0 {
            Err(format!("b3 format version 0 (pre-6.0, final char {last:?}); expected version {expected} (final char {c0:?} or {c1:?})"))
        } else {
            Err(format!("unsupported b3 format version {ver} (final char {last:?}); expected version {expected} (final char {c0:?} or {c1:?})"))
        };
    }
    Ok(bytes)
}

/// Decode a canonical `6.0.0+` (`b31`, format version `1`) digest (final char `'1'` or `'h'`).
pub fn decode_crockford_32(s: &str) -> Result<[u8; 32], String> {
    decode_crockford_32_version(s, B3_FORMAT_V1)
}

/// Decode a frozen Dec 20 `5.0`/`5.1` (`blake3-v3`, format version `0`) digest (final char `'0'` or `'g'`).
pub fn decode_crockford_32_v0(s: &str) -> Result<[u8; 32], String> {
    decode_crockford_32_version(s, B3_FORMAT_V0)
}

/// Decode a strict lowercase Crockford Base32 prefix of length `min_len..=52` into the exact
/// inclusive `[lo, hi]` 32-byte range such that for every `d: [u8; 32]`:
/// `lo <= d && d <= hi  <=>  to_crockford_32(&d).starts_with(s)`.
///
/// Prefixes of length `2..=51` match `b31` raw digest bytes regardless of version nibble;
/// full 52-char strings require canonical `v1` (final char `'1'` or `'h'`).
/// Requires `min_len >= 2` so `lo[0] == hi[0]` (every valid prefix selects exactly one `<00..ff>` shard!).
pub fn decode_crockford_prefix(s: &str, min_len: usize) -> Result<([u8; 32], [u8; 32]), String> {
    assert!(min_len >= 2, "prefix min_len must be >= 2 to determine byte 0 uniquely");
    if s.len() < min_len || s.len() > B3_CROCKFORD_LEN {
        return Err(format!("expected {min_len}..={B3_CROCKFORD_LEN} lowercase Crockford Base32 chars, got {}", s.len()));
    }
    if s.len() == B3_CROCKFORD_LEN {
        let exact = decode_crockford_32(s)?;
        return Ok((exact, exact));
    }
    let mut lo = [0u8; 32];
    let mut hi = [0xffu8; 32];
    let mut bit_pos = 0usize;
    for b in s.bytes() {
        let sym = decode_crockford_char(b)?;
        for shift in (0..5).rev() {
            let bit = (sym >> shift) & 1;
            let byte_i = bit_pos / 8;
            let bit_in_byte = 7 - (bit_pos % 8);
            if bit == 1 {
                lo[byte_i] |= 1 << bit_in_byte;
            } else {
                hi[byte_i] &= !(1 << bit_in_byte);
            }
            bit_pos += 1;
        }
    }
    debug_assert_eq!(lo[0], hi[0]);
    Ok((lo, hi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_bijection_and_known_vectors() {
        let zero = [0u8; 32];
        assert_eq!(to_crockford_32_v0(&zero), "0".repeat(52));
        assert_eq!(decode_crockford_32_v0(&"0".repeat(52)).unwrap(), zero);
        assert_eq!(to_crockford_32(&zero), format!("{}1", "0".repeat(51)));
        assert_eq!(decode_crockford_32(&format!("{}1", "0".repeat(51))).unwrap(), zero);
        assert_eq!(decode_crockford_32_any(&format!("{}1", "0".repeat(51))).unwrap(), (zero, 1));
        assert!(decode_crockford_32(&"0".repeat(52)).is_err(), "v0 rejected by v1 decoder");
        assert!(decode_crockford_32_v0(&format!("{}1", "0".repeat(51))).is_err(), "v1 rejected by v0 decoder");

        let ones = [0xffu8; 32];
        assert_eq!(to_crockford_32_v0(&ones), format!("{}g", "z".repeat(51)));
        assert_eq!(decode_crockford_32_v0(&format!("{}g", "z".repeat(51))).unwrap(), ones);
        let enc_ones = to_crockford_32(&ones);
        assert_eq!(enc_ones, format!("{}h", "z".repeat(51)));
        assert_eq!(decode_crockford_32(&enc_ones).unwrap(), ones);

        for v in 0u8..16 {
            let e0 = to_crockford_32_version(&zero, v);
            let e1 = to_crockford_32_version(&ones, v);
            assert_eq!(decode_crockford_32_any(&e0).unwrap(), (zero, v));
            assert_eq!(decode_crockford_32_any(&e1).unwrap(), (ones, v));
        }

        // Non-palindromic ascending bytes verify MSB-first big-endian bit order.
        let mut ramp = [0u8; 32];
        for (i, b) in ramp.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let enc = to_crockford_32(&ramp);
        assert_eq!(enc.len(), 52);
        assert!(enc.ends_with('1') || enc.ends_with('h'));
        assert_eq!(decode_crockford_32(&enc).unwrap(), ramp);
        let enc_v0 = to_crockford_32_v0(&ramp);
        assert_eq!(&enc[..51], &enc_v0[..51]);
        assert!(enc_v0.ends_with('0') || enc_v0.ends_with('g'));
        assert_eq!(decode_crockford_32_v0(&enc_v0).unwrap(), ramp);
    }

    #[test]
    fn crockford_rejects_wrong_version_nibbles_and_bad_chars() {
        let base = "0".repeat(51);
        for &ch in CROCKFORD_ALPHABET {
            let s = format!("{base}{}", ch as char);
            if ch == b'1' || ch == b'h' {
                assert!(decode_crockford_32(&s).is_ok(), "char {} must be valid v1", ch as char);
            } else {
                assert!(decode_crockford_32(&s).is_err(), "non-v1 trailing char {} must fail v1", ch as char);
            }
            if ch == b'0' || ch == b'g' {
                assert!(decode_crockford_32_v0(&s).is_ok(), "char {} must be valid v0", ch as char);
            } else {
                assert!(decode_crockford_32_v0(&s).is_err(), "non-v0 trailing char {} must fail v0", ch as char);
            }
        }
        for bad in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u', 'A', 'Z', '-', '='] {
            let s = format!("{bad}{}", "0".repeat(51));
            assert!(decode_crockford_32(&s).is_err(), "char {bad:?} must fail");
        }
        assert!(decode_crockford_32(&"0".repeat(51)).is_err());
        assert!(decode_crockford_32(&"0".repeat(53)).is_err());
    }

    #[test]
    fn crockford_preserves_byte_sort_order_and_prefix_range() {
        let mut samples = Vec::new();
        for i in 0u16..512 {
            let mut d = [0u8; 32];
            d[0] = (i >> 3) as u8;
            d[1] = (i & 0xff) as u8;
            d[15] = (i.wrapping_mul(37)) as u8;
            d[31] = (i & 1) as u8;
            samples.push(d);
        }
        for w in samples.windows(2) {
            assert_eq!(w[0].cmp(&w[1]), to_crockford_32(&w[0]).cmp(&to_crockford_32(&w[1])));
        }
        let target = samples[257];
        let enc = to_crockford_32(&target);
        for len in 8..=52 {
            let pref = &enc[..len];
            let (lo, hi) = decode_crockford_prefix(pref, 8).unwrap();
            assert_eq!(lo[0], target[0]);
            assert_eq!(hi[0], target[0]);
            for &cand in &samples {
                assert_eq!(lo <= cand && cand <= hi, to_crockford_32(&cand).starts_with(pref), "prefix len {len}");
            }
        }
    }
}
