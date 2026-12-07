//! Typed error enum mirroring `PragmaRX\Google2FA\Exceptions`.

use thiserror::Error;

/// Error returned by TOTP, HOTP, Base32, secret generation, and URI helpers.
///
/// Mirrors PHP's `PragmaRX\Google2FA\Exceptions\Google2FAException` hierarchy while adding
/// Rust-side safety bounds for DoS protection, canonical Base32 decoding, and URI validation.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Google2FaError {
    /// The secret key is shorter than the required minimum length.
    ///
    /// Mirrors `PragmaRX\Google2FA\Exceptions\SecretKeyTooShortException`.
    #[error("secret key is too short (got {actual} Base32 characters, minimum is {minimum})")]
    SecretKeyTooShort {
        /// Actual length in Base32 characters.
        actual: usize,
        /// Minimum required length in Base32 characters.
        minimum: usize,
    },

    /// The secret key exceeds the bounded maximum length.
    #[error("secret key is too long (got {actual} Base32 characters, maximum is {maximum})")]
    SecretKeyTooLong {
        /// Actual length in Base32 characters.
        actual: usize,
        /// Maximum allowed length in Base32 characters.
        maximum: usize,
    },

    /// The Base32 secret contains characters outside RFC 4648 (`A-Z`, `2-7`).
    ///
    /// Mirrors `PragmaRX\Google2FA\Exceptions\InvalidCharactersException`.
    #[error("invalid Base32 characters in secret key")]
    InvalidCharacters,

    /// The Base32 string length cannot represent a valid unpadded RFC 4648 byte sequence
    /// (`length % 8` is 1, 3, or 6).
    #[error("invalid unpadded Base32 length {length} (remainder mod 8 cannot be 1, 3, or 6)")]
    InvalidBase32Length {
        /// Length of the Base32 string.
        length: usize,
    },

    /// The Base32 string has non-zero unused trailing bits and is therefore non-canonical.
    #[error("non-canonical Base32 encoding (trailing pad bits must be zero)")]
    NonCanonicalBase32,

    /// The secret key length is not a power of two while Google Authenticator compatibility is enforced.
    ///
    /// Mirrors `PragmaRX\Google2FA\Exceptions\IncompatibleWithGoogleAuthenticatorException`.
    #[error("secret key length {length} must be a power of two for Google Authenticator compatibility")]
    IncompatibleWithGoogleAuthenticator {
        /// Actual length in Base32 characters.
        length: usize,
    },

    /// An unsupported HMAC digest algorithm was requested.
    ///
    /// Mirrors `PragmaRX\Google2FA\Exceptions\InvalidAlgorithmException`.
    #[error("unsupported HMAC algorithm `{algorithm}` (expected sha1, sha256, or sha512)")]
    InvalidAlgorithm {
        /// The rejected algorithm name.
        algorithm: String,
    },

    /// The requested verification window exceeds the configured safety cap.
    #[error("verification window {window} exceeds maximum allowed window {max}")]
    WindowTooLarge {
        /// Requested window.
        window: u64,
        /// Maximum permitted window.
        max: u64,
    },

    /// The OTP digit length is outside the supported range (`1..=10`).
    #[error("OTP digit length {digits} is out of range (expected 1..=10)")]
    InvalidOtpLength {
        /// Rejected digit count.
        digits: u32,
    },

    /// The TOTP regeneration period is zero.
    #[error("key regeneration period must be at least 1 second")]
    InvalidPeriod,

    /// The HMAC digest passed to [`crate::Google2Fa::oath_truncate`] is too short for dynamic truncation.
    #[error("HMAC digest length {length} is too short for RFC 4226 dynamic truncation")]
    InvalidDigestLength {
        /// Digest byte length.
        length: usize,
    },

    /// A `company` or `holder` parameter passed to [`crate::Google2Fa::get_qr_code_url`]
    /// contains disallowed ASCII control characters (such as CR, LF, or NUL).
    #[error("invalid control character in otpauth URI parameter `{field}`")]
    InvalidQrParameter {
        /// Name of the rejected parameter (`company` or `holder`).
        field: &'static str,
    },

    /// No secret was passed to a call and no default secret was configured on the client.
    #[error("no secret key provided")]
    MissingSecret,

    /// The operating system CSPRNG failed to supply random bytes.
    #[error("failed to read random bytes from the OS CSPRNG")]
    RandomnessFailed,

    /// The system clock returned a time earlier than the Unix epoch.
    #[error("system clock is earlier than the Unix epoch")]
    SystemClockBeforeEpoch,
}
