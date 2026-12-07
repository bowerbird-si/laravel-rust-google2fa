//! Framework-free RFC 6238 TOTP and RFC 4226 HOTP core matching `pragmarx/google2fa` (`v9.1.0`).
//!
//! # Quick example
//!
//! ```
//! use laravel_rust_google2fa_core::{Algorithm, Google2Fa, Google2FaError};
//!
//! let g2fa = Google2Fa::new();
//! let secret = g2fa.generate_secret_key(32)?;
//! let url = g2fa.get_qr_code_url("Acme Corp", "alice@example.com", &secret)?;
//! assert!(url.starts_with("otpauth://totp/Acme%20Corp:alice%40example.com?secret="));
//!
//! let otp = g2fa.oath_totp_at(&secret, 1_700_000_000)?;
//! assert!(g2fa.verify_key_at(&secret, &otp, 1_700_000_000)?);
//! # Ok::<(), Google2FaError>(())
//! ```

mod algorithm;
mod base32;
mod error;
mod qrcode;
mod totp;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use crate::algorithm::Algorithm;
pub use crate::base32::{
    DEFAULT_SECRET_KEY_LENGTH, MAX_SECRET_KEY_LENGTH, MIN_SECRET_KEY_LENGTH, VALID_FOR_B32, base32_encode,
    remove_invalid_chars, to_base32,
};
pub use crate::error::Google2FaError;
pub use crate::totp::{
    DEFAULT_KEY_REGENERATION, DEFAULT_OTP_LENGTH, DEFAULT_WINDOW, MAX_OTP_LENGTH, MAX_WINDOW, MIN_OTP_LENGTH,
};

/// RFC 6238 TOTP and RFC 4226 HOTP client mirroring `PragmaRX\Google2FA\Google2FA`.
///
/// Stored default secrets are held in [`Zeroizing`] memory, redacted as `[REDACTED]` in
/// [`fmt::Debug`] output, and compared in constant time by [`PartialEq`].
///
/// ```
/// use laravel_rust_google2fa_core::{Algorithm, Google2Fa};
///
/// let g2fa = Google2Fa::new()
///     .with_algorithm(Algorithm::Sha256)
///     .with_window(2)?;
/// assert_eq!(g2fa.algorithm(), Algorithm::Sha256);
/// assert_eq!(g2fa.window(), 2);
/// # Ok::<(), laravel_rust_google2fa_core::Google2FaError>(())
/// ```
#[derive(Clone)]
pub struct Google2Fa {
    algorithm: Algorithm,
    one_time_password_length: u32,
    key_regeneration: u64,
    window: u64,
    enforce_google_authenticator_compatibility: bool,
    strip_code_whitespace: bool,
    secret: Option<Zeroizing<String>>,
}

impl Default for Google2Fa {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Sha1,
            one_time_password_length: DEFAULT_OTP_LENGTH,
            key_regeneration: DEFAULT_KEY_REGENERATION,
            window: DEFAULT_WINDOW,
            enforce_google_authenticator_compatibility: true,
            strip_code_whitespace: false,
            secret: None,
        }
    }
}

impl fmt::Debug for Google2Fa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Google2Fa")
            .field("algorithm", &self.algorithm)
            .field("one_time_password_length", &self.one_time_password_length)
            .field("key_regeneration", &self.key_regeneration)
            .field("window", &self.window)
            .field(
                "enforce_google_authenticator_compatibility",
                &self.enforce_google_authenticator_compatibility,
            )
            .field("strip_code_whitespace", &self.strip_code_whitespace)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl PartialEq for Google2Fa {
    fn eq(&self, other: &Self) -> bool {
        let secrets_equal = match (&self.secret, &other.secret) {
            (None, None) => true,
            (Some(a), Some(b)) => bool::from(a.as_bytes().ct_eq(b.as_bytes())),
            _ => false,
        };
        self.algorithm == other.algorithm
            && self.one_time_password_length == other.one_time_password_length
            && self.key_regeneration == other.key_regeneration
            && self.window == other.window
            && self.enforce_google_authenticator_compatibility
                == other.enforce_google_authenticator_compatibility
            && self.strip_code_whitespace == other.strip_code_whitespace
            && secrets_equal
    }
}

impl Eq for Google2Fa {}

impl Google2Fa {
    /// Creates a client with `pragmarx/google2fa` defaults: SHA-1, 6 digits, 30-second period,
    /// verification window `1`, and Google Authenticator power-of-two compatibility enabled.
    ///
    /// Mirrors `new PragmaRX\Google2FA\Google2FA()`.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Algorithm, Google2Fa};
    ///
    /// let g2fa = Google2Fa::new();
    /// assert_eq!(g2fa.algorithm(), Algorithm::Sha1);
    /// assert_eq!(g2fa.one_time_password_length(), 6);
    /// assert_eq!(g2fa.key_regeneration(), 30);
    /// assert_eq!(g2fa.window(), 1);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the HMAC digest algorithm (fluent builder).
    ///
    /// Mirrors PHP's `setAlgorithm()`.
    #[must_use]
    pub const fn with_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Mutably sets the HMAC digest algorithm.
    ///
    /// Mirrors PHP's `setAlgorithm()`.
    pub fn set_algorithm(&mut self, algorithm: Algorithm) -> &mut Self {
        self.algorithm = algorithm;
        self
    }

    /// Parses and sets the HMAC digest algorithm from a string (`"sha1"`, `"sha256"`, `"sha512"`).
    ///
    /// Mirrors PHP's `setAlgorithm(string $algorithm)`, including its case-sensitive check
    /// (`"SHA1"` is rejected).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidAlgorithm`] if the algorithm string is unsupported.
    pub fn set_algorithm_str(&mut self, algorithm: &str) -> Result<&mut Self, Google2FaError> {
        self.algorithm = algorithm.parse()?;
        Ok(self)
    }

    /// Returns the configured HMAC digest algorithm.
    ///
    /// Mirrors PHP's `getAlgorithm()`.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Sets the number of OTP digits (`1..=10`, default `6`).
    ///
    /// Mirrors PHP's `setOneTimePasswordLength()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidOtpLength`] if `digits` is outside `1..=10`.
    pub fn with_one_time_password_length(mut self, digits: u32) -> Result<Self, Google2FaError> {
        self.set_one_time_password_length(digits)?;
        Ok(self)
    }

    /// Mutably sets the number of OTP digits (`1..=10`).
    ///
    /// Mirrors PHP's `setOneTimePasswordLength()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidOtpLength`] if `digits` is outside `1..=10`.
    pub fn set_one_time_password_length(&mut self, digits: u32) -> Result<&mut Self, Google2FaError> {
        if !(MIN_OTP_LENGTH..=MAX_OTP_LENGTH).contains(&digits) {
            return Err(Google2FaError::InvalidOtpLength { digits });
        }
        self.one_time_password_length = digits;
        Ok(self)
    }

    /// Returns the configured OTP digit count.
    ///
    /// Mirrors PHP's `getOneTimePasswordLength()`.
    #[must_use]
    pub const fn one_time_password_length(&self) -> u32 {
        self.one_time_password_length
    }

    /// Sets the TOTP regeneration interval in seconds (default `30`).
    ///
    /// Mirrors PHP's `setKeyRegeneration()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidPeriod`] if `seconds == 0`.
    pub fn with_key_regeneration(mut self, seconds: u64) -> Result<Self, Google2FaError> {
        self.set_key_regeneration(seconds)?;
        Ok(self)
    }

    /// Mutably sets the TOTP regeneration interval in seconds.
    ///
    /// Mirrors PHP's `setKeyRegeneration()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidPeriod`] if `seconds == 0`.
    pub fn set_key_regeneration(&mut self, seconds: u64) -> Result<&mut Self, Google2FaError> {
        if seconds == 0 {
            return Err(Google2FaError::InvalidPeriod);
        }
        self.key_regeneration = seconds;
        Ok(self)
    }

    /// Returns the TOTP regeneration interval in seconds.
    ///
    /// Mirrors PHP's `getKeyRegeneration()`.
    #[must_use]
    pub const fn key_regeneration(&self) -> u64 {
        self.key_regeneration
    }

    /// Sets the default verification window (`0..=60`, default `1`).
    ///
    /// Mirrors PHP's `setWindow()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::WindowTooLarge`] if `window > MAX_WINDOW`.
    pub fn with_window(mut self, window: u64) -> Result<Self, Google2FaError> {
        self.set_window(window)?;
        Ok(self)
    }

    /// Mutably sets the default verification window (`0..=60`).
    ///
    /// Mirrors PHP's `setWindow()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::WindowTooLarge`] if `window > MAX_WINDOW`.
    pub fn set_window(&mut self, window: u64) -> Result<&mut Self, Google2FaError> {
        if window > MAX_WINDOW {
            return Err(Google2FaError::WindowTooLarge {
                window,
                max: MAX_WINDOW,
            });
        }
        self.window = window;
        Ok(self)
    }

    /// Returns the effective verification window, using `override_window` when `Some`.
    ///
    /// Mirrors PHP's `getWindow($window = null)`.
    #[must_use]
    pub const fn get_window(&self, override_window: Option<u64>) -> u64 {
        match override_window {
            Some(window) => window,
            None => self.window,
        }
    }

    /// Returns the default verification window.
    ///
    /// Mirrors PHP's `getWindow()`.
    #[must_use]
    pub const fn window(&self) -> u64 {
        self.window
    }

    /// Enables or disables Google Authenticator power-of-two Base32 secret length enforcement.
    ///
    /// Mirrors PHP's `setEnforceGoogleAuthenticatorCompatibility()`.
    #[must_use]
    pub const fn with_enforce_google_authenticator_compatibility(mut self, enforce: bool) -> Self {
        self.enforce_google_authenticator_compatibility = enforce;
        self
    }

    /// Mutably sets Google Authenticator power-of-two Base32 secret length enforcement.
    ///
    /// Mirrors PHP's `setEnforceGoogleAuthenticatorCompatibility()`.
    pub fn set_enforce_google_authenticator_compatibility(&mut self, enforce: bool) -> &mut Self {
        self.enforce_google_authenticator_compatibility = enforce;
        self
    }

    /// Returns whether Google Authenticator power-of-two secret length enforcement is active.
    #[must_use]
    pub const fn enforce_google_authenticator_compatibility(&self) -> bool {
        self.enforce_google_authenticator_compatibility
    }

    /// Controls whether ASCII whitespace is stripped from candidate OTP codes before verification.
    ///
    /// Disabled by default for exact parity with PHP `pragmarx/google2fa::verifyKey()`.
    #[must_use]
    pub const fn with_strip_code_whitespace(mut self, strip: bool) -> Self {
        self.strip_code_whitespace = strip;
        self
    }

    /// Mutably controls whether ASCII whitespace is stripped from candidate OTP codes.
    pub fn set_strip_code_whitespace(&mut self, strip: bool) -> &mut Self {
        self.strip_code_whitespace = strip;
        self
    }

    /// Returns whether ASCII whitespace is stripped from candidate OTP codes before verification.
    #[must_use]
    pub const fn strip_code_whitespace(&self) -> bool {
        self.strip_code_whitespace
    }

    /// Sets a default secret key on this instance (stored in [`Zeroizing`] memory).
    ///
    /// Mirrors PHP's `setSecret()`.
    #[must_use]
    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(Zeroizing::new(secret.into()));
        self
    }

    /// Mutably sets a default secret key on this instance.
    ///
    /// Mirrors PHP's `setSecret()`.
    pub fn set_secret(&mut self, secret: impl Into<String>) -> &mut Self {
        self.secret = Some(Zeroizing::new(secret.into()));
        self
    }

    /// Returns the passed secret if `Some`, otherwise the configured default secret.
    ///
    /// Mirrors PHP's `getSecret($secret = null)`.
    #[must_use]
    pub fn secret<'a>(&'a self, override_secret: Option<&'a str>) -> Option<&'a str> {
        override_secret.or_else(|| self.secret.as_deref().map(String::as_str))
    }

    /// Generates a cryptographically random Base32 secret key of `length` characters.
    ///
    /// Mirrors PHP's `generateSecretKey($length = 32)` (pass [`DEFAULT_SECRET_KEY_LENGTH`] for
    /// the 32-character default).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::SecretKeyTooShort`], [`Google2FaError::SecretKeyTooLong`],
    /// [`Google2FaError::IncompatibleWithGoogleAuthenticator`],
    /// [`Google2FaError::InvalidBase32Length`], or [`Google2FaError::RandomnessFailed`].
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{DEFAULT_SECRET_KEY_LENGTH, Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// let secret = g2fa.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)?;
    /// assert_eq!(secret.len(), 32);
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn generate_secret_key(&self, length: usize) -> Result<String, Google2FaError> {
        self.generate_secret_key_with_prefix(length, b"")
    }

    /// Generates a cryptographically random Base32 secret key prefixed with Base32-encoded `prefix`.
    ///
    /// Mirrors PHP's `generateSecretKey($length, $prefix)` and `generateBase32RandomKey($length, $prefix)`:
    /// `prefix` is encoded with [`to_base32`] and followed by `length` random Base32 characters.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::SecretKeyTooShort`], [`Google2FaError::SecretKeyTooLong`],
    /// [`Google2FaError::IncompatibleWithGoogleAuthenticator`],
    /// [`Google2FaError::InvalidBase32Length`], [`Google2FaError::NonCanonicalBase32`], or
    /// [`Google2FaError::RandomnessFailed`].
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// let secret = g2fa.generate_secret_key_with_prefix(59, b"ant")?;
    /// assert_eq!(secret.len(), 64);
    /// assert!(secret.starts_with("MFXHI"));
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn generate_secret_key_with_prefix(
        &self,
        length: usize,
        prefix: &[u8],
    ) -> Result<String, Google2FaError> {
        base32::generate_secret_key_with_prefix(
            length,
            prefix,
            self.enforce_google_authenticator_compatibility,
        )
    }

    /// Strictly decodes a Base32 secret string into raw key bytes wrapped in [`Zeroizing`].
    ///
    /// Mirrors PHP's `base32Decode()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidCharacters`], [`Google2FaError::SecretKeyTooShort`],
    /// [`Google2FaError::SecretKeyTooLong`],
    /// [`Google2FaError::IncompatibleWithGoogleAuthenticator`],
    /// [`Google2FaError::InvalidBase32Length`], or [`Google2FaError::NonCanonicalBase32`].
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let decoded = Google2Fa::new().base32_decode("ADUMJO5634NPDEKW")?;
    /// assert_eq!(decoded.as_slice(), &[0, 232, 196, 187, 190, 223, 26, 241, 145, 86]);
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn base32_decode(&self, secret: &str) -> Result<Zeroizing<Vec<u8>>, Google2FaError> {
        base32::decode_secret(secret, self.enforce_google_authenticator_compatibility)
    }

    /// Encodes bytes into unpadded uppercase RFC 4648 Base32.
    ///
    /// Mirrors PHP's `toBase32()`.
    #[must_use]
    pub fn to_base32(&self, input: &[u8]) -> String {
        to_base32(input)
    }

    /// Alias for [`Self::to_base32`].
    #[must_use]
    pub fn base32_encode(&self, input: &[u8]) -> String {
        base32_encode(input)
    }

    /// Removes every character not in the uppercase RFC 4648 Base32 alphabet (`A-Z`, `2-7`).
    ///
    /// Mirrors PHP's `removeInvalidChars()`.
    #[must_use]
    pub fn remove_invalid_chars(&self, input: &str) -> String {
        remove_invalid_chars(input)
    }

    /// Converts a Unix timestamp in seconds to a TOTP time-step counter (`unix_secs / period`).
    ///
    /// Mirrors PHP's `getTimestamp()` for a deterministic timestamp.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::Google2Fa;
    ///
    /// assert_eq!(Google2Fa::new().get_timestamp(786_402_000), 26_213_400);
    /// ```
    #[must_use]
    pub const fn get_timestamp(&self, unix_secs: u64) -> u64 {
        unix_secs / self.key_regeneration
    }

    /// Returns the current UTC TOTP time-step counter (`now / period`).
    ///
    /// Mirrors PHP's `getTimestamp()`.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::SystemClockBeforeEpoch`] if the system clock precedes 1970-01-01.
    pub fn current_timestamp(&self) -> Result<u64, Google2FaError> {
        let now = current_unix_secs()?;
        Ok(self.get_timestamp(now))
    }

    /// Computes an RFC 4226 HOTP code for the Base32 `secret` and 64-bit `counter`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` fails validation or Base32 decoding.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// // RFC 4226 Appendix D test vector (secret = "12345678901234567890", counter = 0)
    /// assert_eq!(g2fa.oath_hotp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 0)?, "755224");
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn oath_hotp(&self, secret: &str, counter: u64) -> Result<String, Google2FaError> {
        let raw_secret = self.decode_totp_secret(secret)?;
        totp::format_hotp_raw(
            self.algorithm,
            &raw_secret,
            counter,
            self.one_time_password_length,
        )
    }

    /// Computes an RFC 6238 TOTP code for the Base32 `secret` and time-step `timestamp` counter.
    ///
    /// Mirrors PHP's `oathTotp($secret, $counter)` where `$counter` is the time-step returned by
    /// [`Self::get_timestamp`]. For raw Unix seconds, see [`Self::oath_totp_at`].
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` fails validation or Base32 decoding.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// assert_eq!(g2fa.oath_totp("ADUMJO5634NPDEKW", 26_213_400)?, "512396");
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn oath_totp(&self, secret: &str, timestamp: u64) -> Result<String, Google2FaError> {
        self.oath_hotp(secret, timestamp)
    }

    /// Computes an RFC 6238 TOTP code for the Base32 `secret` at `unix_secs` seconds since epoch.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` fails validation or Base32 decoding.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// assert_eq!(g2fa.oath_totp_at("ADUMJO5634NPDEKW", 786_402_000)?, "512396");
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn oath_totp_at(&self, secret: &str, unix_secs: u64) -> Result<String, Google2FaError> {
        self.oath_totp(secret, self.get_timestamp(unix_secs))
    }

    /// Computes the current TOTP code for `secret` using the system clock.
    ///
    /// Mirrors PHP's `getCurrentOtp($secret)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid or the system clock is invalid.
    pub fn get_current_otp(&self, secret: &str) -> Result<String, Google2FaError> {
        let counter = self.current_timestamp()?;
        self.oath_totp(secret, counter)
    }

    /// Applies RFC 4226 dynamic truncation to a raw HMAC digest and returns the last
    /// [`Self::one_time_password_length`] decimal digits, matching PHP's `oathTruncate($hash)`
    /// (`substr((string) $value, -$digits)`: not left-padded, but zeros that lead the kept suffix
    /// stay).
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let hash = [0x00, 0x0F, 0xC9, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00];
    /// assert_eq!(Google2Fa::new().oath_truncate(&hash)?, "034567");
    /// # Ok::<(), Google2FaError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidDigestLength`] if `hash` is too short for dynamic truncation.
    pub fn oath_truncate(&self, hash: &[u8]) -> Result<String, Google2FaError> {
        totp::truncate_unpadded(hash, self.one_time_password_length)
    }

    /// Verifies a user-supplied OTP `code` against `secret` at the current system time using the
    /// configured verification window.
    ///
    /// Mirrors PHP's `verifyKey($secret, $key)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid or the system clock fails.
    pub fn verify_key(&self, secret: &str, code: &str) -> Result<bool, Google2FaError> {
        let now = current_unix_secs()?;
        self.verify_key_at(secret, code, now)
    }

    /// Argument-swapped alias for [`Self::verify_key`], mirroring PHP's `verify($key, $secret)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid or the system clock fails.
    pub fn verify(&self, code: &str, secret: &str) -> Result<bool, Google2FaError> {
        self.verify_key(secret, code)
    }

    /// Verifies `code` against `secret` at `unix_secs` using the configured window.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// assert!(g2fa.verify_key_at("ADUMJO5634NPDEKW", "512396", 786_402_000)?);
    /// assert!(!g2fa.verify_key_at("ADUMJO5634NPDEKW", "000000", 786_402_000)?);
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn verify_key_at(&self, secret: &str, code: &str, unix_secs: u64) -> Result<bool, Google2FaError> {
        self.verify_key_with_window(secret, code, self.window, unix_secs)
    }

    /// Verifies `code` against `secret` at `unix_secs` with an explicit `window` (`0..=60`).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::WindowTooLarge`] if `window > MAX_WINDOW`, or a secret error.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// assert!(g2fa.verify_key_with_window("ADUMJO5634NPDEKW", "558854", 2, 786_402_000)?);
    /// assert!(!g2fa.verify_key_with_window("ADUMJO5634NPDEKW", "558854", 1, 786_402_000)?);
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn verify_key_with_window(
        &self,
        secret: &str,
        code: &str,
        window: u64,
        unix_secs: u64,
    ) -> Result<bool, Google2FaError> {
        let counter = self.get_timestamp(unix_secs);
        Ok(self
            .verify_at_counter(secret, code, Some(window), counter, None)?
            .is_some())
    }

    /// Verifies `code` against `secret` at the current system time while rejecting any time-step
    /// counter `<= old_timestamp` (replay protection).
    ///
    /// Returns `Ok(Some(matched_counter))` on match (persist `matched_counter` as the next
    /// `old_timestamp`), or `Ok(None)` when no eligible code matches.
    ///
    /// Mirrors PHP's `verifyKeyNewer($secret, $key, $oldTimestamp, $window)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid, `window > MAX_WINDOW`, or the system
    /// clock fails.
    pub fn verify_key_newer(
        &self,
        secret: &str,
        code: &str,
        old_timestamp: Option<u64>,
        window: Option<u64>,
    ) -> Result<Option<u64>, Google2FaError> {
        let now = current_unix_secs()?;
        self.verify_key_newer_at(secret, code, old_timestamp, window, now)
    }

    /// Verifies `code` against `secret` at `unix_secs` while rejecting any time-step counter
    /// `<= old_timestamp` (replay protection).
    ///
    /// Returns `Ok(Some(matched_counter))` on match, or `Ok(None)` otherwise.
    ///
    /// Mirrors PHP's `verifyKeyNewer($secret, $key, $oldTimestamp, $window, $timestamp)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid or `window > MAX_WINDOW`.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let g2fa = Google2Fa::new();
    /// let matched = g2fa.verify_key_newer_at("ADUMJO5634NPDEKW", "239815", Some(26_213_401), Some(2), 786_402_000)?;
    /// assert_eq!(matched, Some(26_213_402));
    /// let replay = g2fa.verify_key_newer_at("ADUMJO5634NPDEKW", "239815", matched, Some(2), 786_402_000)?;
    /// assert_eq!(replay, None);
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn verify_key_newer_at(
        &self,
        secret: &str,
        code: &str,
        old_timestamp: Option<u64>,
        window: Option<u64>,
        unix_secs: u64,
    ) -> Result<Option<u64>, Google2FaError> {
        let counter = self.get_timestamp(unix_secs);
        self.verify_at_counter(secret, code, window, counter, old_timestamp)
    }

    /// Verifies `code` against `secret` at a precomputed TOTP `counter` (time-step) with optional
    /// `window` override and replay-protection `old_counter`.
    ///
    /// Matches PHP's `verifyKey($secret, $key, $window, $timestamp, $oldTimestamp)` directly when
    /// callers already work in time-step counters.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid or the effective window exceeds
    /// [`MAX_WINDOW`].
    pub fn verify_at_counter(
        &self,
        secret: &str,
        code: &str,
        window: Option<u64>,
        counter: u64,
        old_counter: Option<u64>,
    ) -> Result<Option<u64>, Google2FaError> {
        let effective_window = self.get_window(window);
        if effective_window > MAX_WINDOW {
            return Err(Google2FaError::WindowTooLarge {
                window: effective_window,
                max: MAX_WINDOW,
            });
        }

        let raw_secret = self.decode_totp_secret(secret)?;
        let normalized_code = if self.strip_code_whitespace {
            Some(Zeroizing::new(
                code.chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect::<String>(),
            ))
        } else {
            None
        };
        let candidate = normalized_code.as_ref().map_or(code, |c| c.as_str());

        totp::find_valid_otp_constant_time(
            self.algorithm,
            &raw_secret,
            candidate,
            self.one_time_password_length,
            effective_window,
            counter,
            old_counter,
        )
    }

    /// Builds an `otpauth://totp/...` provisioning URI for authenticator apps.
    ///
    /// Matches PHP's `QRCode::getQRCodeUrl($company, $holder, $secret)` with RFC 3986
    /// percent-encoding, while rejecting ASCII control characters in `company`/`holder` and
    /// validating `secret` as a canonical RFC 4648 Base32 key.
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidQrParameter`] if `company` or `holder` contains ASCII
    /// control characters, or a secret validation error if `secret` is invalid.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::{Google2Fa, Google2FaError};
    ///
    /// let url = Google2Fa::new().get_qr_code_url("company", "holder", "ADUMJO5634NPDEKW")?;
    /// assert_eq!(
    ///     url,
    ///     "otpauth://totp/company:holder?secret=ADUMJO5634NPDEKW&issuer=company&algorithm=SHA1&digits=6&period=30"
    /// );
    /// # Ok::<(), Google2FaError>(())
    /// ```
    pub fn get_qr_code_url(
        &self,
        company: &str,
        holder: &str,
        secret: &str,
    ) -> Result<String, Google2FaError> {
        qrcode::build_qr_code_url(
            company,
            holder,
            secret,
            self.algorithm,
            self.one_time_password_length,
            self.key_regeneration,
            self.enforce_google_authenticator_compatibility,
        )
    }

    /// Resolves and decodes a TOTP secret, preserving PHP `oathTotp`'s early `< 8` length check.
    fn decode_totp_secret(&self, secret: &str) -> Result<Zeroizing<Vec<u8>>, Google2FaError> {
        if secret.len() < 8 {
            return Err(Google2FaError::SecretKeyTooShort {
                actual: secret.len(),
                minimum: MIN_SECRET_KEY_LENGTH,
            });
        }
        self.base32_decode(secret)
    }
}

fn current_unix_secs() -> Result<u64, Google2FaError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Google2FaError::SystemClockBeforeEpoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "ADUMJO5634NPDEKW";
    const RFC_SHA1_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890" (20 bytes)
    const RFC_SHA256_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"; // 32 bytes
    const RFC_SHA512_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"; // 64 bytes

    #[test]
    fn rfc4226_hotp_vectors() -> Result<(), Google2FaError> {
        let g2fa = Google2Fa::new();
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
            "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(g2fa.oath_hotp(RFC_SHA1_SECRET, counter as u64)?, *code);
        }
        Ok(())
    }

    #[test]
    fn rfc6238_totp_vectors_sha1_sha256_sha512() -> Result<(), Google2FaError> {
        let vectors = [
            (59u64, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        let sha1 = Google2Fa::new()
            .with_algorithm(Algorithm::Sha1)
            .with_one_time_password_length(8)?;
        let sha256 = Google2Fa::new()
            .with_algorithm(Algorithm::Sha256)
            .with_one_time_password_length(8)?
            .with_enforce_google_authenticator_compatibility(false);
        let sha512 = Google2Fa::new()
            .with_algorithm(Algorithm::Sha512)
            .with_one_time_password_length(8)?
            .with_enforce_google_authenticator_compatibility(false);

        for (ts, e1, e256, e512) in vectors {
            assert_eq!(sha1.oath_totp_at(RFC_SHA1_SECRET, ts)?, e1);
            assert_eq!(sha256.oath_totp_at(RFC_SHA256_SECRET, ts)?, e256);
            assert_eq!(sha512.oath_totp_at(RFC_SHA512_SECRET, ts)?, e512);
        }
        Ok(())
    }

    #[test]
    fn equality_compares_secrets() {
        let a = Google2Fa::new().with_secret(TEST_SECRET);
        assert_eq!(a, Google2Fa::new().with_secret(TEST_SECRET));
        assert_ne!(a, Google2Fa::new().with_secret("ADUMJO5634NPDEKX"));
        assert_ne!(a, Google2Fa::new());
        assert_ne!(
            a,
            Google2Fa::new()
                .with_secret(TEST_SECRET)
                .with_algorithm(Algorithm::Sha256)
        );
    }

    #[test]
    fn algorithm_names_are_case_sensitive_like_php() {
        let mut g2fa = Google2Fa::new();
        assert!(g2fa.set_algorithm_str("sha512").is_ok());
        assert_eq!(g2fa.algorithm(), Algorithm::Sha512);
        assert_eq!(
            g2fa.set_algorithm_str("SHA1").map(|engine| engine.algorithm()),
            Err(Google2FaError::InvalidAlgorithm {
                algorithm: "SHA1".to_owned()
            })
        );
    }

    #[test]
    fn debug_redacts_secret() {
        let g2fa = Google2Fa::new().with_secret(TEST_SECRET);
        let formatted = format!("{g2fa:?}");
        assert!(!formatted.contains(TEST_SECRET));
        assert!(formatted.contains("[REDACTED]"));
    }

    #[test]
    fn strict_base32_rejects_padding_invalid_lengths_and_non_canonical_bits() {
        let g2fa = Google2Fa::new().with_enforce_google_authenticator_compatibility(false);
        // Padding '=' rejected as InvalidCharacters
        assert_eq!(
            g2fa.base32_decode("ADUMJO5634NPDEKW===="),
            Err(Google2FaError::InvalidCharacters)
        );
        // Remainder 1 (17 chars) rejected as InvalidBase32Length
        assert_eq!(
            g2fa.base32_decode("AAAAAAAAAAAAAAAAA"),
            Err(Google2FaError::InvalidBase32Length { length: 17 })
        );
        // Non-canonical trailing bits: 20 chars ending in 'B' (value 1, 4 unused low bits non-zero)
        assert_eq!(
            g2fa.base32_decode("AAAAAAAAAAAAAAAAAAAB"),
            Err(Google2FaError::NonCanonicalBase32)
        );
        // Canonical 20-char key ending in 'A' (value 0) succeeds
        assert!(g2fa.base32_decode("AAAAAAAAAAAAAAAAAAAA").is_ok());
    }

    #[test]
    fn rejects_oversized_window_and_secret() {
        let g2fa = Google2Fa::new();
        assert_eq!(
            g2fa.verify_key_with_window(TEST_SECRET, "512396", MAX_WINDOW + 1, 786_402_000),
            Err(Google2FaError::WindowTooLarge {
                window: MAX_WINDOW + 1,
                max: MAX_WINDOW
            })
        );
        let huge = "A".repeat(MAX_SECRET_KEY_LENGTH + 1);
        assert_eq!(
            g2fa.base32_decode(&huge),
            Err(Google2FaError::SecretKeyTooLong {
                actual: MAX_SECRET_KEY_LENGTH + 1,
                maximum: MAX_SECRET_KEY_LENGTH,
            })
        );
        assert_eq!(
            g2fa.generate_secret_key(MAX_SECRET_KEY_LENGTH + 1),
            Err(Google2FaError::SecretKeyTooLong {
                actual: MAX_SECRET_KEY_LENGTH + 1,
                maximum: MAX_SECRET_KEY_LENGTH,
            })
        );
    }

    #[test]
    fn strip_code_whitespace_option() -> Result<(), Google2FaError> {
        let strict = Google2Fa::new();
        assert!(!strict.verify_key_at(TEST_SECRET, "512 396", 786_402_000)?);

        let lenient = Google2Fa::new().with_strip_code_whitespace(true);
        assert!(lenient.verify_key_at(TEST_SECRET, " 512 396\t", 786_402_000)?);
        assert!(!lenient.verify_key_at(TEST_SECRET, "512-396", 786_402_000)?);
        Ok(())
    }

    #[test]
    fn qr_url_rejects_control_chars_and_invalid_secret() {
        let g2fa = Google2Fa::new();
        assert_eq!(
            g2fa.get_qr_code_url("Acme\r\nEvil", "alice@example.com", TEST_SECRET),
            Err(Google2FaError::InvalidQrParameter { field: "company" })
        );
        assert_eq!(
            g2fa.get_qr_code_url("Acme", "alice\0@example.com", TEST_SECRET),
            Err(Google2FaError::InvalidQrParameter { field: "holder" })
        );
        assert_eq!(
            g2fa.get_qr_code_url("Acme", "alice", "ADUMJO5634NPDEKW&issuer=evil"),
            Err(Google2FaError::InvalidCharacters)
        );
    }

    #[test]
    fn generated_non_power_of_two_keys_are_always_canonical() -> Result<(), Google2FaError> {
        let g2fa = Google2Fa::new().with_enforce_google_authenticator_compatibility(false);
        for len in [16usize, 18, 20, 21, 23, 24, 32] {
            for _ in 0..16 {
                let secret = g2fa.generate_secret_key(len)?;
                assert_eq!(secret.len(), len);
                let _ = g2fa.base32_decode(&secret)?;
                let otp = g2fa.oath_totp(&secret, 100)?;
                assert_eq!(otp.len(), 6);
            }
        }
        Ok(())
    }
}
