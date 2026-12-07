//! RFC 4648 Base32 encoding, strict decoding, validation, and CSPRNG secret key generation.

use zeroize::Zeroizing;

use crate::Google2FaError;

/// Valid uppercase RFC 4648 Base32 characters (`A-Z`, `2-7`).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Support\Constants::VALID_FOR_B32`.
pub const VALID_FOR_B32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Default generated secret length in Base32 characters (160 bits of entropy).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Google2FA::generateSecretKey($length = 32)`.
pub const DEFAULT_SECRET_KEY_LENGTH: usize = 32;

/// Minimum Base32 secret length enforced during validation (16 chars = 80 raw key bits,
/// matching PHP's `strlen($b32) * 8 >= 128`).
pub const MIN_SECRET_KEY_LENGTH: usize = 16;

/// Maximum Base32 secret length accepted to prevent unbounded allocation and CPU usage.
pub const MAX_SECRET_KEY_LENGTH: usize = 1024;

/// Encodes a 5-bit value (`0..32`) as its uppercase Base32 symbol without a secret-indexed table
/// lookup: `0..26` maps to `A-Z` and `26..32` to `2-7`.
#[inline]
const fn encode_symbol_ct(value: u8) -> u8 {
    // b'2' - 26 - b'A' == -41, i.e. 215 modulo 256.
    let digit_shift = ct_in_range(value, 26, 31) & 215;
    value.wrapping_add(b'A').wrapping_add(digit_shift)
}

/// Encodes raw bytes into unpadded uppercase RFC 4648 Base32.
///
/// Mirrors PHP's `PragmaRX\Google2FA\Support\Base32::toBase32()`.
///
/// ```
/// use laravel_rust_google2fa_core::to_base32;
///
/// assert_eq!(to_base32(b"PragmaRX"), "KBZGCZ3NMFJFQ");
/// assert_eq!(to_base32(b""), "");
/// ```
#[must_use]
pub fn to_base32(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }

    let out_len = (input.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(out_len);

    let mut buffer: u16 = 0;
    let mut bits_left: u8 = 0;

    for &byte in input {
        buffer = (buffer << 8) | u16::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as u8;
            out.push(char::from(encode_symbol_ct(idx)));
        }
    }

    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as u8;
        out.push(char::from(encode_symbol_ct(idx)));
    }

    out
}

/// Alias for [`to_base32`], encoding bytes to unpadded uppercase RFC 4648 Base32.
///
/// ```
/// use laravel_rust_google2fa_core::base32_encode;
///
/// assert_eq!(base32_encode(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
/// ```
#[must_use]
pub fn base32_encode(input: &[u8]) -> String {
    to_base32(input)
}

/// Removes every character that is not in the uppercase RFC 4648 Base32 alphabet (`A-Z`, `2-7`).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Google2FA::removeInvalidChars()`.
///
/// ```
/// use laravel_rust_google2fa_core::remove_invalid_chars;
///
/// assert_eq!(remove_invalid_chars("ADUMJO5634NPDEKW!1-@@@"), "ADUMJO5634NPDEKW");
/// ```
#[must_use]
pub fn remove_invalid_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&c| matches!(c, 'A'..='Z' | '2'..='7'))
        .collect()
}

/// Returns `0xFF` when `lo <= byte <= hi`, otherwise `0x00`, without branching on `byte`.
#[inline]
const fn ct_in_range(byte: u8, lo: u8, hi: u8) -> u8 {
    let b = byte as i16;
    // Both differences are negative exactly when `byte` lies in the range; the arithmetic shift
    // then yields `-1` (all ones), otherwise `0`.
    (((lo as i16 - 1 - b) & (b - hi as i16 - 1)) >> 8) as u8
}

/// Uppercases one ASCII byte (`a-z` to `A-Z`) without branching on its value.
#[inline]
const fn ct_ascii_uppercase(byte: u8) -> u8 {
    byte ^ (ct_in_range(byte, b'a', b'z') & 0x20)
}

/// Decodes one uppercase Base32 symbol in constant time.
///
/// Returns `(value, valid)` where `valid` is `0xFF` for `A-Z` and `2-7` and `0x00` otherwise; the
/// value is `0` for invalid bytes. Secrets are decoded on every verification, so the decoder avoids
/// secret-dependent branches and table lookups (the same approach as `paragonie/constant_time_encoding`,
/// which `pragmarx/google2fa` uses).
#[inline]
const fn decode_symbol_ct(byte: u8) -> (u8, u8) {
    let upper = ct_in_range(byte, b'A', b'Z');
    let digit = ct_in_range(byte, b'2', b'7');
    let value = (upper & byte.wrapping_sub(b'A')) | (digit & byte.wrapping_sub(b'2').wrapping_add(26));
    (value, upper | digit)
}

/// Validates a Base32 secret string according to `pragmarx/google2fa` and strict RFC 4648 rules.
///
/// Uppercases ASCII input prior to checking (PHP `strtoupper`), returning an owned
/// [`Zeroizing<String>`] containing the normalized uppercase secret. Checks run in PHP's order:
/// characters, Google Authenticator power-of-two length, minimum length; then the strict RFC 4648
/// unpadded length rule. The character scan visits every byte without an early exit.
pub(crate) fn validate_and_normalize_secret(
    secret: &str,
    enforce_google_authenticator_compatibility: bool,
) -> Result<Zeroizing<String>, Google2FaError> {
    if secret.len() > MAX_SECRET_KEY_LENGTH {
        return Err(Google2FaError::SecretKeyTooLong {
            actual: secret.len(),
            maximum: MAX_SECRET_KEY_LENGTH,
        });
    }

    let mut upper = Zeroizing::new(Vec::with_capacity(secret.len()));
    let mut valid_all: u8 = 0xFF;
    for &byte in secret.as_bytes() {
        let normalized = ct_ascii_uppercase(byte);
        valid_all &= decode_symbol_ct(normalized).1;
        upper.push(normalized);
    }

    // 1. Invalid characters (PHP `checkForValidCharacters`).
    if valid_all != 0xFF {
        return Err(Google2FaError::InvalidCharacters);
    }
    // Every byte is now in `A-Z` or `2-7`, so the bytes are valid UTF-8.
    let Ok(text) = std::str::from_utf8(&upper) else {
        return Err(Google2FaError::InvalidCharacters);
    };
    let normalized = Zeroizing::new(text.to_owned());

    let len = normalized.len();

    // 2. Empty secret is SecretKeyTooShort (in PHP (0 & -1) == 0 so power-of-two passes and
    //    checkIsBigEnough throws SecretKeyTooShortException).
    if len == 0 {
        return Err(Google2FaError::SecretKeyTooShort {
            actual: 0,
            minimum: MIN_SECRET_KEY_LENGTH,
        });
    }

    // 3. Google Authenticator compatibility: Base32 char count must be a power of two.
    if enforce_google_authenticator_compatibility && !len.is_power_of_two() {
        return Err(Google2FaError::IncompatibleWithGoogleAuthenticator { length: len });
    }

    // 4. Minimum length check: strlen(b32) * 8 >= 128 -> len >= 16.
    if len < MIN_SECRET_KEY_LENGTH {
        return Err(Google2FaError::SecretKeyTooShort {
            actual: len,
            minimum: MIN_SECRET_KEY_LENGTH,
        });
    }

    // 5. Strict RFC 4648 unpadded Base32 length check (remainder mod 8 cannot be 1, 3, or 6).
    let rem = len % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(Google2FaError::InvalidBase32Length { length: len });
    }

    Ok(normalized)
}

/// Strictly decodes an unpadded RFC 4648 Base32 secret string into a [`Zeroizing<Vec<u8>>`].
///
/// Validates alphabet, bounds, Google Authenticator power-of-two compatibility (if enabled),
/// minimum length (`>= 16`), valid unpadded Base32 length, and canonical zero trailing bits.
///
/// Mirrors PHP's `PragmaRX\Google2FA\Support\Base32::base32Decode()`.
pub(crate) fn decode_secret(
    secret: &str,
    enforce_google_authenticator_compatibility: bool,
) -> Result<Zeroizing<Vec<u8>>, Google2FaError> {
    let normalized = validate_and_normalize_secret(secret, enforce_google_authenticator_compatibility)?;
    decode_canonical_unpadded_base32(&normalized)
}

/// Strictly decodes an already-uppercased, valid-alphabet, valid-length unpadded Base32 string.
///
/// Runs in time that depends only on the input length: every symbol is decoded without
/// secret-dependent branches, invalid symbols are accumulated into one flag, and the canonical
/// trailing-bit check happens once at the end.
pub(crate) fn decode_canonical_unpadded_base32(
    upper_b32: &str,
) -> Result<Zeroizing<Vec<u8>>, Google2FaError> {
    let bytes = upper_b32.as_bytes();
    let len = bytes.len();
    let rem = len % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(Google2FaError::InvalidBase32Length { length: len });
    }

    let out_len = (len * 5) / 8;
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));

    let mut buffer = Zeroizing::new(0u32);
    let mut bits_left: u8 = 0;
    let mut valid_all: u8 = 0xFF;

    for &byte in bytes {
        let (val, valid) = decode_symbol_ct(byte);
        valid_all &= valid;
        *buffer = (*buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((*buffer >> bits_left) & 0xFF) as u8);
        }
    }

    if valid_all != 0xFF {
        return Err(Google2FaError::InvalidCharacters);
    }

    // Strict canonicality: any leftover bits (< 8) must be zero.
    if bits_left > 0 {
        let mask = (1u32 << bits_left) - 1;
        if (*buffer & mask) != 0 {
            return Err(Google2FaError::NonCanonicalBase32);
        }
    }

    Ok(out)
}

/// Generates a CSPRNG Base32 secret key with an optional raw-byte prefix.
///
/// Matches PHP's `generateBase32RandomKey($length, $prefix)`: encodes `prefix` to unpadded
/// Base32 and appends `length` random Base32 characters, then validates the resulting secret.
///
/// When the resulting total length has trailing pad bits (`total_len % 8` in `{2, 4, 5, 7}`),
/// the unused trailing bits of the final random symbol are masked to zero so the generated
/// key is always canonical RFC 4648 Base32.
pub(crate) fn generate_secret_key_with_prefix(
    length: usize,
    prefix: &[u8],
    enforce_google_authenticator_compatibility: bool,
) -> Result<String, Google2FaError> {
    // Compute the unpadded Base32 length of `prefix` before allocating so oversized prefixes fail
    // immediately without allocating a large intermediate buffer.
    let encoded_prefix_len = (prefix.len() / 5)
        .checked_mul(8)
        .and_then(|full| full.checked_add(((prefix.len() % 5) * 8).div_ceil(5)))
        .ok_or(Google2FaError::SecretKeyTooLong {
            actual: usize::MAX,
            maximum: MAX_SECRET_KEY_LENGTH,
        })?;

    let total_len = encoded_prefix_len
        .checked_add(length)
        .ok_or(Google2FaError::SecretKeyTooLong {
            actual: usize::MAX,
            maximum: MAX_SECRET_KEY_LENGTH,
        })?;

    if total_len > MAX_SECRET_KEY_LENGTH {
        return Err(Google2FaError::SecretKeyTooLong {
            actual: total_len,
            maximum: MAX_SECRET_KEY_LENGTH,
        });
    }

    if total_len == 0 {
        return Err(Google2FaError::SecretKeyTooShort {
            actual: 0,
            minimum: MIN_SECRET_KEY_LENGTH,
        });
    }

    if enforce_google_authenticator_compatibility && !total_len.is_power_of_two() {
        return Err(Google2FaError::IncompatibleWithGoogleAuthenticator { length: total_len });
    }

    if total_len < MIN_SECRET_KEY_LENGTH {
        return Err(Google2FaError::SecretKeyTooShort {
            actual: total_len,
            minimum: MIN_SECRET_KEY_LENGTH,
        });
    }

    let rem = total_len % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(Google2FaError::InvalidBase32Length { length: total_len });
    }

    let encoded_prefix = if prefix.is_empty() {
        String::new()
    } else {
        to_base32(prefix)
    };
    debug_assert_eq!(encoded_prefix.len(), encoded_prefix_len);

    let mut random_bytes = Zeroizing::new(vec![0u8; length]);
    if length > 0 {
        getrandom::fill(&mut random_bytes).map_err(|_| Google2FaError::RandomnessFailed)?;
    }

    let mut secret = String::with_capacity(total_len);
    secret.push_str(&encoded_prefix);

    for (idx, &byte) in random_bytes.iter().enumerate() {
        // 256 % 32 == 0, so (byte & 0x1F) is strictly uniform over 0..32 with zero modulo bias.
        let mut sym = byte & 0x1F;
        if idx + 1 == length {
            let unused_bits = (total_len * 5) % 8;
            if unused_bits > 0 {
                let clear_mask = !((1u8 << unused_bits) - 1);
                sym &= clear_mask;
            }
        }
        secret.push(char::from(encode_symbol_ct(sym)));
    }

    // Verify canonicality (also catches the edge case length == 0 with a non-canonical prefix).
    let _ = decode_secret(&secret, enforce_google_authenticator_compatibility)?;

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_decode(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'2'..=b'7' => Some(byte - b'2' + 26),
            _ => None,
        }
    }

    #[test]
    fn constant_time_helpers_match_reference_for_every_byte() {
        for byte in 0..=u8::MAX {
            let (value, valid) = decode_symbol_ct(byte);
            match reference_decode(byte) {
                Some(expected) => {
                    assert_eq!(valid, 0xFF, "byte {byte}");
                    assert_eq!(value, expected, "byte {byte}");
                }
                None => {
                    assert_eq!(valid, 0x00, "byte {byte}");
                    assert_eq!(value, 0, "byte {byte}");
                }
            }
            assert_eq!(ct_ascii_uppercase(byte), byte.to_ascii_uppercase(), "byte {byte}");
        }
        for value in 0u8..32 {
            assert_eq!(
                encode_symbol_ct(value),
                VALID_FOR_B32.as_bytes()[usize::from(value)]
            );
        }
    }

    #[test]
    fn non_ascii_and_whitespace_are_invalid_characters() {
        for secret in [
            "ADUMJO5634NPDEK\u{0130}",
            "ADUMJO5634NPDEK ",
            "ADUMJO5634NPDEK\n",
            "\u{212A}DUMJO5634NPDEKW",
        ] {
            assert_eq!(
                validate_and_normalize_secret(secret, false),
                Err(Google2FaError::InvalidCharacters),
                "{secret:?}"
            );
        }
    }

    #[test]
    fn decode_round_trips_encode() -> Result<(), Google2FaError> {
        for len in 10..=64usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 % 256) as u8).collect();
            let encoded = to_base32(&bytes);
            assert_eq!(
                decode_canonical_unpadded_base32(&encoded)?.as_slice(),
                bytes.as_slice()
            );
        }
        Ok(())
    }

    #[test]
    fn generate_secret_key_with_prefix_encodes_zero_byte_and_caps_before_encoding()
    -> Result<(), Google2FaError> {
        // Unlike PHP (`if ($prefix)` treats `"0"` as empty), Rust encodes `b"0"` -> `"GA"`.
        let secret = generate_secret_key_with_prefix(14, b"0", true)?;
        assert_eq!(secret.len(), 16);
        assert!(secret.starts_with("GA"));

        // Oversized prefix fails immediately with SecretKeyTooLong.
        let oversized = vec![b'A'; MAX_SECRET_KEY_LENGTH];
        assert_eq!(
            generate_secret_key_with_prefix(0, &oversized, false),
            Err(Google2FaError::SecretKeyTooLong {
                actual: (oversized.len() * 8).div_ceil(5),
                maximum: MAX_SECRET_KEY_LENGTH,
            })
        );
        Ok(())
    }
}
