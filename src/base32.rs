//! Strict canonical lowercase Crockford Base32 (`0-9a-hjkmnp-tv-z`) for 256-bit BLAKE3 digests.
//!
//! Encoding 256 bits (32 bytes) MSB-first produces exactly 52 characters (`52 * 5 = 260` bits).
//! The 4 unused low bits of the 52nd character MUST be zero (so char #52 is always `'0'` or `'g'`),
//! making `encode`/`decode` a strict mathematical bijection with **zero** non-canonical aliases
//! (no uppercase, no `i`/`l`/`o`/`u`, no hyphens, no `=` padding).
//!
//! Because `'0'..'9' < 'a'..'z'` in ASCII matches values `0..31` monotonically, lexicographic
//! order on encoded strings equals big-endian byte order on `[u8; 32]`.

/// 32-character lowercase Crockford Base32 alphabet (omits `i`, `l`, `o`, `u`).
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Exact encoded length of a 256-bit (32-byte) digest in Crockford Base32.
pub const B3_CROCKFORD_LEN: usize = 52;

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

/// Encode a 32-byte (256-bit) BLAKE3 digest into 52 strict lowercase Crockford Base32 characters.
pub fn to_crockford_32(bytes: &[u8; 32]) -> String {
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
    // 256 % 5 == 1 bit remaining; shift left by 4 so trailing 4 pad bits are zero ('0' or 'g').
    debug_assert_eq!(bits, 1);
    debug_assert_eq!(out_idx, B3_CROCKFORD_LEN - 1);
    let last_sym = ((bit_buf & 0x01) << 4) as usize;
    out[out_idx] = CROCKFORD_ALPHABET[last_sym];
    String::from_utf8(out.to_vec()).expect("CROCKFORD_ALPHABET produces valid ASCII")
}

/// Decode a strict 52-char lowercase Crockford Base32 string into `[u8; 32]`.
/// Rejects wrong lengths, non-Crockford characters (including uppercase, `i/l/o/u`, `-`),
/// and any non-zero trailing 4 padding bits on the 52nd character.
pub fn decode_crockford_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != B3_CROCKFORD_LEN {
        return Err(format!("expected {B3_CROCKFORD_LEN} lowercase Crockford Base32 chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    let mut bit_buf: u16 = 0;
    let mut bits: u8 = 0;
    let mut out_idx = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        let sym = decode_crockford_char(b)?;
        if idx + 1 == B3_CROCKFORD_LEN {
            if (sym & 0x0f) != 0 {
                return Err(format!("non-canonical trailing bits in Crockford Base32 digest (final char {:?} must be '0' or 'g')", b as char));
            }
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
    Ok(out)
}

/// Decode a strict lowercase Crockford Base32 prefix of length `min_len..=52` into the exact
/// inclusive `[lo, hi]` 32-byte range such that for every `d: [u8; 32]`:
/// `lo <= d && d <= hi  <=>  to_crockford_32(&d).starts_with(s)`.
///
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
        assert_eq!(to_crockford_32(&zero), "0".repeat(52));
        assert_eq!(decode_crockford_32(&"0".repeat(52)).unwrap(), zero);

        let ones = [0xffu8; 32];
        let enc_ones = to_crockford_32(&ones);
        assert_eq!(enc_ones, format!("{}g", "z".repeat(51)));
        assert_eq!(decode_crockford_32(&enc_ones).unwrap(), ones);

        // Non-palindromic ascending bytes verify MSB-first big-endian bit order.
        let mut ramp = [0u8; 32];
        for (i, b) in ramp.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let enc = to_crockford_32(&ramp);
        assert_eq!(enc.len(), 52);
        assert!(enc.ends_with('0') || enc.ends_with('g'));
        assert_eq!(decode_crockford_32(&enc).unwrap(), ramp);
    }

    #[test]
    fn crockford_rejects_all_non_canonical_trailing_bits_and_bad_chars() {
        let base = "0".repeat(51);
        for &ch in CROCKFORD_ALPHABET {
            let s = format!("{base}{}", ch as char);
            if ch == b'0' || ch == b'g' {
                assert!(decode_crockford_32(&s).is_ok(), "char {} must be valid", ch as char);
            } else {
                assert!(decode_crockford_32(&s).is_err(), "non-canonical trailing char {} must fail", ch as char);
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
