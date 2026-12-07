//! Supported HMAC digest algorithms for HOTP and TOTP generation.

use std::fmt;
use std::str::FromStr;

use crate::Google2FaError;

/// HMAC hashing algorithm used for RFC 4226 HOTP and RFC 6238 TOTP generation.
///
/// Mirrors PHP's `PragmaRX\Google2FA\Support\Constants::SHA1`, `SHA256`, and `SHA512`.
/// Defaults to [`Algorithm::Sha1`] for broadest compatibility with authenticator apps.
///
/// ```
/// use laravel_rust_google2fa_core::Algorithm;
///
/// assert_eq!(Algorithm::default(), Algorithm::Sha1);
/// assert_eq!(Algorithm::Sha256.as_str(), "sha256");
/// assert_eq!(Algorithm::Sha512.otpauth_name(), "SHA512");
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// HMAC-SHA1 (PHP `Constants::SHA1`, default).
    #[default]
    Sha1,
    /// HMAC-SHA256 (PHP `Constants::SHA256`).
    Sha256,
    /// HMAC-SHA512 (PHP `Constants::SHA512`).
    Sha512,
}

impl Algorithm {
    /// Returns the lowercase algorithm identifier used by PHP's `getAlgorithm()`.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::Algorithm;
    ///
    /// assert_eq!(Algorithm::Sha1.as_str(), "sha1");
    /// assert_eq!(Algorithm::Sha256.as_str(), "sha256");
    /// assert_eq!(Algorithm::Sha512.as_str(), "sha512");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Returns the uppercase algorithm identifier used in `otpauth://` URIs.
    ///
    /// ```
    /// use laravel_rust_google2fa_core::Algorithm;
    ///
    /// assert_eq!(Algorithm::Sha1.otpauth_name(), "SHA1");
    /// assert_eq!(Algorithm::Sha256.otpauth_name(), "SHA256");
    /// assert_eq!(Algorithm::Sha512.otpauth_name(), "SHA512");
    /// ```
    #[must_use]
    pub const fn otpauth_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = Google2FaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("sha1") {
            Ok(Self::Sha1)
        } else if value.eq_ignore_ascii_case("sha256") {
            Ok(Self::Sha256)
        } else if value.eq_ignore_ascii_case("sha512") {
            Ok(Self::Sha512)
        } else {
            Err(Google2FaError::InvalidAlgorithm {
                algorithm: value.to_owned(),
            })
        }
    }
}

impl TryFrom<&str> for Algorithm {
    type Error = Google2FaError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}
