//! Lowercase hexadecimal.

pub fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

pub fn decode_lower_hex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    if let Some(c) = text.chars().find(|c| !matches!(c, '0'..='9' | 'a'..='f')) {
        return Err(format!("{c:?} is no lowercase hexadecimal digit"));
    }
    if text.len() != 2 * N {
        return Err(format!("expected {} lowercase hexadecimal digits, not {}", 2 * N, text.len()));
    }
    let digit = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut bytes = [0; N];
    for (byte, &[high, low]) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = digit(high) << 4 | digit(low);
    }
    Ok(bytes)
}

#[test]
fn only_lowercase_hexadecimal_digits_are_read() {
    assert_eq!(decode_lower_hex::<2>("0af9"), Ok([0x0a, 0xf9]));
    for (wrong, why) in
        [("0aF9", "'F' is no"), ("0a:9", "':' is no"), ("0aé", "'é' is no"), ("0a9é", "'é' is no"), ("0af", "not 3"), ("0af90", "not 5"), ("", "not 0")]
    {
        assert!(decode_lower_hex::<2>(wrong).unwrap_err().contains(why), "{wrong}");
    }
}
