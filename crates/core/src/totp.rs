//! RFC 4226 HOTP and RFC 6238 TOTP computation, dynamic truncation, and constant-time verification.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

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

/// Computes the raw HMAC digest for a decoded secret key and 64-bit big-endian counter.
pub(crate) fn compute_hmac(algorithm: Algorithm, secret: &[u8], counter: u64) -> Zeroizing<Vec<u8>> {
    let counter_bytes = counter.to_be_bytes();
    match algorithm {
        Algorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret)
                .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        Algorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret)
                .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        Algorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(secret)
                .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
    }
}

/// Applies RFC 4226 Section 5.4 dynamic truncation to an HMAC digest and returns the truncated
/// decimal digits (without left zero-padding, matching PHP's `oathTruncate`).
pub(crate) fn truncate_unpadded(hash: &[u8], digits: u32) -> Result<String, Google2FaError> {
    if !(MIN_OTP_LENGTH..=MAX_OTP_LENGTH).contains(&digits) {
        return Err(Google2FaError::InvalidOtpLength { digits });
    }
    let Some(&last) = hash.last() else {
        return Err(Google2FaError::InvalidDigestLength { length: 0 });
    };
    let offset = usize::from(last & 0x0F);
    let Some(slice) = hash.get(offset..offset + 4) else {
        return Err(Google2FaError::InvalidDigestLength { length: hash.len() });
    };
    let word = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) & 0x7FFF_FFFF;

    let code = if digits == 10 {
        word
    } else {
        let modulo = 10u32.pow(digits);
        word % modulo
    };
    Ok(code.to_string())
}

/// Computes a zero-padded HOTP code from an already-decoded raw secret key and 64-bit counter.
pub(crate) fn format_hotp_raw(
    algorithm: Algorithm,
    raw_secret: &[u8],
    counter: u64,
    digits: u32,
) -> Result<String, Google2FaError> {
    if !(MIN_OTP_LENGTH..=MAX_OTP_LENGTH).contains(&digits) {
        return Err(Google2FaError::InvalidOtpLength { digits });
    }
    let digest = compute_hmac(algorithm, raw_secret, counter);
    let Some(&last) = digest.last() else {
        return Err(Google2FaError::InvalidDigestLength { length: 0 });
    };
    let offset = usize::from(last & 0x0F);
    let Some(slice) = digest.get(offset..offset + 4) else {
        return Err(Google2FaError::InvalidDigestLength { length: digest.len() });
    };
    let word = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) & 0x7FFF_FFFF;
    let code = if digits == 10 {
        word
    } else {
        word % 10u32.pow(digits)
    };
    let width = digits as usize;
    Ok(format!("{code:0width$}"))
}

/// Verifies a candidate OTP code across `[start..=end]` in constant time over the full window,
/// returning the earliest matching counter if one matches.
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

    let expected_len = digits as usize;
    if candidate_code.len() != expected_len || !candidate_code.bytes().all(|byte| byte.is_ascii_digit()) {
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

    let candidate_bytes = candidate_code.as_bytes();
    let mut found = Choice::from(0u8);
    let mut matched_step: u64 = 0;

    for step in start..=end {
        let expected = format_hotp_raw(algorithm, raw_secret, step, digits)?;
        let is_match = expected.as_bytes().ct_eq(candidate_bytes);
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
