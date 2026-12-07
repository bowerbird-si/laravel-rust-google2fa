//! RFC 4226 HOTP and RFC 6238 TOTP computation, dynamic truncation, and constant-time verification.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::Algorithm;
use crate::Google2FaError;

/// Default verification window (`±1` time-step around the current step).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Google2FA::$window = 1`.
pub const DEFAULT_WINDOW: u64 = 1;

/// Maximum permitted verification window (`±60` time-steps) to bound verification work.
pub const MAX_WINDOW: u64 = 60;

/// Default TOTP time-step period in seconds (`30`).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Google2FA::$keyRegeneration = 30`.
pub const DEFAULT_KEY_REGENERATION: u64 = 30;

/// Default OTP digit count (`6`).
///
/// Mirrors PHP's `PragmaRX\Google2FA\Google2FA::$oneTimePasswordLength = 6`.
pub const DEFAULT_OTP_LENGTH: u32 = 6;

/// Minimum supported OTP digit count.
pub const MIN_OTP_LENGTH: u32 = 1;

/// Maximum supported OTP digit count (fits RFC 4226's 31-bit truncated integer `<= 2_147_483_647`).
pub const MAX_OTP_LENGTH: u32 = 10;

/// Largest supported HMAC output (HMAC-SHA-512, 64 bytes).
const MAX_DIGEST_LEN: usize = 64;

/// Fixed-size buffer holding the decimal digits of one OTP code.
type OtpDigits = Zeroizing<[u8; MAX_OTP_LENGTH as usize]>;

/// Fixed-size buffer holding one HMAC digest.
type DigestBuffer = Zeroizing<[u8; MAX_DIGEST_LEN]>;

/// Returns `digits` as a `usize` after checking it lies in `MIN_OTP_LENGTH..=MAX_OTP_LENGTH`.
fn checked_digits(digits: u32) -> Result<usize, Google2FaError> {
    if (MIN_OTP_LENGTH..=MAX_OTP_LENGTH).contains(&digits) {
        // `digits <= 10`, so the conversion is lossless on every platform.
        Ok(digits as usize)
    } else {
        Err(Google2FaError::InvalidOtpLength { digits })
    }
}

/// Runs one HMAC over the 8-byte counter and copies the tag into `out`, returning its length.
///
/// The MAC state (which holds key-derived inner and outer pads) is zeroized on drop through the
/// `zeroize` features of `hmac`, `sha1`, and `sha2`; the returned tag copy is wiped here.
fn hmac_into<M: Mac + KeyInit>(secret: &[u8], counter: &[u8; 8], out: &mut [u8; MAX_DIGEST_LEN]) -> usize {
    let mut mac = <M as KeyInit>::new_from_slice(secret)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(counter);
    let mut tag = mac.finalize().into_bytes();
    let len = tag.len().min(MAX_DIGEST_LEN);
    out[..len].copy_from_slice(&tag[..len]);
    tag.as_mut_slice().zeroize();
    len
}

/// Computes the raw HMAC digest for a decoded secret key and 64-bit big-endian counter.
///
/// Returns a zeroizing fixed buffer and the number of meaningful bytes in it.
fn compute_hmac(algorithm: Algorithm, secret: &[u8], counter: u64) -> (DigestBuffer, usize) {
    let counter_bytes = counter.to_be_bytes();
    let mut out: DigestBuffer = Zeroizing::new([0u8; MAX_DIGEST_LEN]);
    let len = match algorithm {
        Algorithm::Sha1 => hmac_into::<Hmac<Sha1>>(secret, &counter_bytes, &mut out),
        Algorithm::Sha256 => hmac_into::<Hmac<Sha256>>(secret, &counter_bytes, &mut out),
        Algorithm::Sha512 => hmac_into::<Hmac<Sha512>>(secret, &counter_bytes, &mut out),
    };
    (out, len)
}

/// Applies RFC 4226 Section 5.4 dynamic truncation, returning the 31-bit integer.
///
/// Scans every in-bounds candidate offset (`0..=min(15, hash.len() - 4)`) in fixed order and
/// selects the 4-byte big-endian word matching `last & 0x0F` with [`ConditionallySelectable`],
/// avoiding a secret-dependent memory address lookup on HMAC digests.
fn dynamic_truncate(hash: &[u8]) -> Result<u32, Google2FaError> {
    let Some(&last) = hash.last() else {
        return Err(Google2FaError::InvalidDigestLength { length: 0 });
    };
    if hash.len() < 4 {
        return Err(Google2FaError::InvalidDigestLength { length: hash.len() });
    }
    let target_offset = last & 0x0F;
    let max_offset = (hash.len() - 4).min(15) as u8;
    let mut selected: u32 = 0;
    let mut found = Choice::from(0u8);
    for offset in 0..=max_offset {
        let idx = usize::from(offset);
        let word = u32::from_be_bytes([hash[idx], hash[idx + 1], hash[idx + 2], hash[idx + 3]]);
        let is_target = offset.ct_eq(&target_offset);
        selected.conditional_assign(&word, is_target);
        found |= is_target;
    }
    if !bool::from(found) {
        return Err(Google2FaError::InvalidDigestLength { length: hash.len() });
    }
    Ok(selected & 0x7FFF_FFFF)
}

/// Writes the lowest `digits` decimal digits of `value`, left zero-padded, into `out[..digits]`.
///
/// Always runs exactly `digits` iterations of division by the constant `10`, so the work done does
/// not depend on the magnitude of the secret-derived `value` (unlike `format!`/`Display`, which
/// stops once the remaining value is zero).
fn write_padded_digits(mut value: u32, digits: usize, out: &mut [u8; MAX_OTP_LENGTH as usize]) {
    for slot in out[..digits].iter_mut().rev() {
        // `value % 10 < 10`, so the narrowing is lossless.
        *slot = b'0' + (value % 10) as u8;
        value /= 10;
    }
    value.zeroize();
}

/// Computes the zero-padded HOTP digits for an already-decoded raw secret key and 64-bit counter.
fn hotp_digits(
    algorithm: Algorithm,
    raw_secret: &[u8],
    counter: u64,
    digits: usize,
) -> Result<OtpDigits, Google2FaError> {
    let (digest, len) = compute_hmac(algorithm, raw_secret, counter);
    let mut word = dynamic_truncate(&digest[..len])?;
    let mut out: OtpDigits = Zeroizing::new([0u8; MAX_OTP_LENGTH as usize]);
    write_padded_digits(word, digits, &mut out);
    word.zeroize();
    Ok(out)
}

/// Applies RFC 4226 dynamic truncation to an HMAC digest and returns the last `digits` decimal
/// digits of the truncated integer, exactly like PHP's `oathTruncate`:
/// `substr((string) $temp, -$digits)`.
///
/// The result is not left zero-padded when the integer has fewer than `digits` digits, but it keeps
/// any zeros that lead the retained suffix (for example `1_034_567` with 6 digits gives `"034567"`).
pub(crate) fn truncate_unpadded(hash: &[u8], digits: u32) -> Result<String, Google2FaError> {
    let digits = checked_digits(digits)?;
    let mut decimal = dynamic_truncate(hash)?.to_string();
    let start = decimal.len().saturating_sub(digits);
    // `decimal` is ASCII, so every index is a char boundary.
    Ok(decimal.split_off(start))
}

/// Computes a zero-padded HOTP code from an already-decoded raw secret key and 64-bit counter.
pub(crate) fn format_hotp_raw(
    algorithm: Algorithm,
    raw_secret: &[u8],
    counter: u64,
    digits: u32,
) -> Result<String, Google2FaError> {
    let digits = checked_digits(digits)?;
    let code = hotp_digits(algorithm, raw_secret, counter, digits)?;
    Ok(code[..digits].iter().copied().map(char::from).collect())
}

/// Verifies a candidate OTP code across `[start..=end]` in constant time over the full window,
/// returning the earliest matching counter if one matches.
///
/// The window bounds, the candidate's length, and whether it is all ASCII digits are public
/// (attacker-chosen or configuration) values, so the early returns on them leak nothing secret.
/// Every counter in the window is computed and compared, and the match is recorded with
/// [`subtle`] selection, so timing does not reveal which time-step (if any) matched.
pub(crate) fn find_valid_otp_constant_time(
    algorithm: Algorithm,
    raw_secret: &[u8],
    candidate_code: &str,
    digits: u32,
    window: u64,
    counter: u64,
    old_counter: Option<u64>,
) -> Result<Option<u64>, Google2FaError> {
    if window > MAX_WINDOW {
        return Err(Google2FaError::WindowTooLarge {
            window,
            max: MAX_WINDOW,
        });
    }
    let digits = checked_digits(digits)?;

    let candidate_bytes = candidate_code.as_bytes();
    if candidate_bytes.len() != digits || !candidate_bytes.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }

    let start = match old_counter {
        Some(u64::MAX) => return Ok(None),
        Some(old) => counter.saturating_sub(window).max(old.saturating_add(1)),
        None => counter.saturating_sub(window),
    };
    let end = counter.saturating_add(window);
    if start > end {
        return Ok(None);
    }

    let mut found = Choice::from(0u8);
    let mut matched_step: u64 = 0;

    for step in start..=end {
        let expected = hotp_digits(algorithm, raw_secret, step, digits)?;
        let is_match = expected[..digits].ct_eq(candidate_bytes);
        // Record the first matching counter without branching on secret-derived values.
        let take_this = is_match & !found;
        matched_step.conditional_assign(&step, take_this);
        found |= is_match;
    }

    if bool::from(found) {
        Ok(Some(matched_step))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 20-byte digest whose offset nibble is `0` and whose first word is `1_034_567`.
    const LEADING_ZERO_DIGEST: [u8; 20] = [
        0x00, 0x0F, 0xC9, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
    ];

    #[test]
    fn truncate_keeps_zero_leading_the_suffix_like_php_substr() -> Result<(), Google2FaError> {
        assert_eq!(dynamic_truncate(&LEADING_ZERO_DIGEST)?, 1_034_567);
        assert_eq!(truncate_unpadded(&LEADING_ZERO_DIGEST, 6)?, "034567");
        assert_eq!(truncate_unpadded(&LEADING_ZERO_DIGEST, 7)?, "1034567");
        // Fewer digits than requested: no padding (PHP `substr("1034567", -10)`).
        assert_eq!(truncate_unpadded(&LEADING_ZERO_DIGEST, 10)?, "1034567");
        assert_eq!(truncate_unpadded(&LEADING_ZERO_DIGEST, 1)?, "7");
        Ok(())
    }

    #[test]
    fn padded_digits_match_format_for_every_width() {
        for value in [0u32, 7, 1_034_567, 2_147_483_647, 999_999, 100_000] {
            for digits in 1..=MAX_OTP_LENGTH as usize {
                let mut out = [0u8; MAX_OTP_LENGTH as usize];
                write_padded_digits(value, digits, &mut out);
                let modulo = 10u64.pow(u32::try_from(digits).unwrap_or(10));
                let expected = format!("{:0digits$}", u64::from(value) % modulo);
                assert_eq!(
                    &out[..digits],
                    expected.as_bytes(),
                    "value {value} digits {digits}"
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_digit_counts_and_short_digests() {
        assert_eq!(
            truncate_unpadded(&LEADING_ZERO_DIGEST, 0),
            Err(Google2FaError::InvalidOtpLength { digits: 0 })
        );
        assert_eq!(
            truncate_unpadded(&LEADING_ZERO_DIGEST, 11),
            Err(Google2FaError::InvalidOtpLength { digits: 11 })
        );
        assert_eq!(
            truncate_unpadded(&[], 6),
            Err(Google2FaError::InvalidDigestLength { length: 0 })
        );
        // Offset nibble 0x0F needs 19 bytes; a 4-byte digest is too short.
        assert_eq!(
            truncate_unpadded(&[1, 2, 3, 0x0F], 6),
            Err(Google2FaError::InvalidDigestLength { length: 4 })
        );
        assert_eq!(
            format_hotp_raw(Algorithm::Sha1, b"key", 0, 0),
            Err(Google2FaError::InvalidOtpLength { digits: 0 })
        );
    }

    #[test]
    fn returns_earliest_matching_step_like_php() -> Result<(), Google2FaError> {
        // With one digit and a wide window, the same code repeats inside the window; PHP's
        // `findValidOTP` returns the first (earliest) step, which is what callers persist.
        let key = b"12345678901234567890";
        let (counter, window) = (1_000u64, 10u64);
        let mut checked = 0;
        for code in 0..10u8 {
            let candidate = char::from(b'0' + code).to_string();
            let mut matches = Vec::new();
            for step in counter - window..=counter + window {
                if format_hotp_raw(Algorithm::Sha1, key, step, 1)? == candidate {
                    matches.push(step);
                }
            }
            let found =
                find_valid_otp_constant_time(Algorithm::Sha1, key, &candidate, 1, window, counter, None)?;
            assert_eq!(found, matches.first().copied(), "code {candidate}");
            if matches.len() > 1 {
                checked += 1;
            }
        }
        assert!(checked > 0, "no repeated code in the window");
        Ok(())
    }

    #[test]
    fn verification_edges_never_overflow() -> Result<(), Google2FaError> {
        let key = b"12345678901234567890";
        let at_max = format_hotp_raw(Algorithm::Sha1, key, u64::MAX, 6)?;
        let at_zero = format_hotp_raw(Algorithm::Sha1, key, 0, 6)?;
        // Window saturates at both ends of the counter range.
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, &at_max, 6, MAX_WINDOW, u64::MAX, None)?,
            Some(u64::MAX)
        );
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, &at_zero, 6, MAX_WINDOW, 0, None)?,
            Some(0)
        );
        // `old_counter == u64::MAX` can never be exceeded.
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, &at_max, 6, 1, u64::MAX, Some(u64::MAX))?,
            None
        );
        // `old_counter == 0` only rejects counter 0.
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, &at_zero, 6, 1, 0, Some(0))?,
            None
        );
        // Wrong lengths and non-digits never match.
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, "", 6, 1, 0, None)?,
            None
        );
        assert_eq!(
            find_valid_otp_constant_time(Algorithm::Sha1, key, "７５５２２４", 6, 1, 0, None)?,
            None
        );
        Ok(())
    }
}
