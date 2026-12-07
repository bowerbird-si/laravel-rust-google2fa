//! Rust port of [`pragmarx/google2fa`](https://github.com/antonioribeiro/google2fa) (`v9.1.0`)
//! and [`pragmarx/google2fa-laravel`](https://github.com/antonioribeiro/google2fa-laravel)
//! (`v3.0.1`) for Laravel for Rust `0.2`.
//!
//! Re-exports the framework-free [`laravel_rust_google2fa_core`] crate and adds
//! [`Google2FaConfig`], [`Google2FaService`], [`Google2FaServiceProvider`], [`Authenticator`],
//! [`OtpStatus`], [`Google2FaMiddleware`], and [`Google2FaStatelessMiddleware`].
//!
//! # Quick example
//!
//! ```
//! use laravel_rust_google2fa::{Google2Fa, Google2FaError};
//!
//! let g2fa = Google2Fa::new();
//! let secret = g2fa.generate_secret_key(32)?;
//! let qr_url = g2fa.get_qr_code_url("Acme Corp", "alice@example.com", &secret)?;
//! assert!(qr_url.starts_with("otpauth://totp/Acme%20Corp:alice%40example.com?secret="));
//!
//! let otp = g2fa.oath_totp_at(&secret, 1_700_000_000)?;
//! assert!(g2fa.verify_key_at(&secret, &otp, 1_700_000_000)?);
//! # Ok::<(), Google2FaError>(())
//! ```

mod authenticator;
mod config;
mod laravel_adapter;

pub use laravel_rust_google2fa_core::{
    Algorithm, DEFAULT_KEY_REGENERATION, DEFAULT_OTP_LENGTH, DEFAULT_SECRET_KEY_LENGTH, DEFAULT_WINDOW,
    Google2Fa, Google2FaError, MAX_OTP_LENGTH, MAX_SECRET_KEY_LENGTH, MAX_WINDOW, MIN_OTP_LENGTH,
    MIN_SECRET_KEY_LENGTH, VALID_FOR_B32, base32_encode, remove_invalid_chars, to_base32,
};

pub use crate::authenticator::{
    Authenticator, AuthenticatorError, LaravelSessionStore, MemorySessionStore, NoopSessionStore, OtpStatus,
    SESSION_AUTH_BINDING, SESSION_AUTH_PASSED, SESSION_AUTH_TIME, SESSION_OTP_TIMESTAMP, TwoFactorSession,
    user_subject,
};
pub use crate::config::{DEFAULT_OTP_INPUT, DEFAULT_SESSION_VAR, ErrorMessages, Google2FaConfig};
pub use crate::laravel_adapter::{
    ChallengeContext, Google2FaMiddleware, Google2FaService, Google2FaServiceProvider,
    Google2FaStatelessMiddleware, HasTwoFactorSecret,
};
