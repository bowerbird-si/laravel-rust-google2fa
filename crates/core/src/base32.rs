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

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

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
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(char::from(ALPHABET[idx]));
        }
    }

    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(char::from(ALPHABET[idx]));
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

/// Decodes a Base32 byte (`A-Z` or `2-7`) to its 5-bit value, or `None` if invalid.
#[inline]
const fn decode_base32_byte(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'2'..=b'7' => Some(b - b'2' + 26),
        _ => None,
    }
}

/// Validates a Base32 secret string according to `pragmarx/google2fa` and strict RFC 4648 rules.
///
/// Uppercases ASCII input prior to checking, returning an owned [`Zeroizing<String>`] containing
/// the normalized uppercase secret.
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

    let normalized = Zeroizing::new(secret.to_ascii_uppercase());

    // 1. Check for invalid characters (matches PHP checkForValidCharacters).
    for &byte in normalized.as_bytes() {
        if decode_base32_byte(byte).is_none() {
            return Err(Google2FaError::InvalidCharacters);
        }
    }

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

    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for &byte in bytes {
        let Some(val) = decode_base32_byte(byte) else {
            return Err(Google2FaError::InvalidCharacters);
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    // Strict canonicality: any leftover bits (< 8) must be zero.
    if bits_left > 0 {
        let mask = (1u32 << bits_left) - 1;
        if (buffer & mask) != 0 {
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
    let encoded_prefix = if prefix.is_empty() {
        String::new()
    } else {
        to_base32(prefix)
    };

    let total_len = encoded_prefix
        .len()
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
        secret.push(char::from(ALPHABET[usize::from(sym)]));
    }

    // Verify canonicality (also catches the edge case length == 0 with a non-canonical prefix).
    let _ = decode_secret(&secret, enforce_google_authenticator_compatibility)?;

    Ok(secret)
}
