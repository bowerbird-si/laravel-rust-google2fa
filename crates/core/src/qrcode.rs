//! `otpauth://totp/...` URI generation with RFC 3986 percent-encoding matching PHP `rawurlencode`.

use crate::{Algorithm, Google2FaError, base32::validate_and_normalize_secret};

/// Percent-encodes `input` according to RFC 3986 (matching PHP's `rawurlencode`).
///
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) pass through unchanged; all other
/// bytes are encoded as `%XX` with uppercase hexadecimal digits.
pub(crate) fn raw_url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}

/// Validates that `value` contains no ASCII control characters (including CR, LF, and NUL).
fn reject_control_chars(value: &str, field: &'static str) -> Result<(), Google2FaError> {
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(Google2FaError::InvalidQrParameter { field });
    }
    Ok(())
}

/// Builds an `otpauth://totp/...` provisioning URI matching PHP's `QRCode::getQRCodeUrl()`.
///
/// Rejects control characters in `company` or `holder` and validates `secret` as a canonical
/// RFC 4648 Base32 secret to prevent query-parameter injection.
pub(crate) fn build_qr_code_url(
    company: &str,
    holder: &str,
    secret: &str,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    enforce_google_authenticator_compatibility: bool,
) -> Result<String, Google2FaError> {
    reject_control_chars(company, "company")?;
    reject_control_chars(holder, "holder")?;

    let normalized_secret =
        validate_and_normalize_secret(secret, enforce_google_authenticator_compatibility)?;
    // Also verify canonical trailing bits on the secret.
    let _ = crate::base32::decode_canonical_unpadded_base32(&normalized_secret)?;

    let encoded_company = raw_url_encode(company);
    let encoded_holder = raw_url_encode(holder);

    Ok(format!(
        "otpauth://totp/{encoded_company}:{encoded_holder}?secret={secret}&issuer={encoded_company}&algorithm={alg}&digits={digits}&period={period}",
        secret = normalized_secret.as_str(),
        alg = algorithm.otpauth_name(),
    ))
}
