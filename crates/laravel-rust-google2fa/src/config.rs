//! Configuration types mirroring `pragmarx/google2fa-laravel`'s `config/google2fa.php`.

use laravel::config::Env;
use laravel::http::StatusCode;
use laravel_rust_google2fa_core::{
    Algorithm, DEFAULT_KEY_REGENERATION, DEFAULT_OTP_LENGTH, DEFAULT_WINDOW, Google2Fa, Google2FaError,
    MAX_OTP_LENGTH, MAX_WINDOW, MIN_OTP_LENGTH,
};

/// Default session namespace key (`google2fa`).
///
/// Mirrors PHP's `config('google2fa.session_var')`.
pub const DEFAULT_SESSION_VAR: &str = "google2fa";

/// Default request input field name (`one_time_password`).
///
/// Mirrors PHP's `config('google2fa.otp_input')`.
pub const DEFAULT_OTP_INPUT: &str = "one_time_password";

/// Error messages returned on failed or missing OTP challenges.
///
/// Mirrors PHP's `config('google2fa.error_messages')`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorMessages {
    /// Message returned when a submitted OTP fails verification (HTTP 422).
    pub wrong_otp: String,
    /// Message returned when an OTP submission is missing or empty (HTTP 400).
    pub cannot_be_empty: String,
    /// Fallback message for any other error status.
    pub unknown: String,
}

impl Default for ErrorMessages {
    fn default() -> Self {
        Self {
            wrong_otp: "The 'One Time Password' typed was wrong.".to_owned(),
            cannot_be_empty: "One Time Password cannot be empty.".to_owned(),
            unknown: "An unknown error has occurred. Please try again.".to_owned(),
        }
    }
}

impl ErrorMessages {
    /// Creates the default error messages matching `pragmarx/google2fa-laravel`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `wrong_otp` error message.
    #[must_use]
    pub fn with_wrong_otp(mut self, message: impl Into<String>) -> Self {
        self.wrong_otp = message.into();
        self
    }

    /// Sets the `cannot_be_empty` error message.
    #[must_use]
    pub fn with_cannot_be_empty(mut self, message: impl Into<String>) -> Self {
        self.cannot_be_empty = message.into();
        self
    }

    /// Sets the fallback `unknown` error message.
    #[must_use]
    pub fn with_unknown(mut self, message: impl Into<String>) -> Self {
        self.unknown = message.into();
        self
    }

    /// Returns the message mapped to `status`, matching PHP's `ErrorBag::getErrorBagForStatusCode()`.
    #[must_use]
    pub fn for_status(&self, status: StatusCode) -> &str {
        match status {
            StatusCode::UNPROCESSABLE_ENTITY => &self.wrong_otp,
            StatusCode::BAD_REQUEST => &self.cannot_be_empty,
            _ => &self.unknown,
        }
    }
}

/// Application configuration for `laravel-rust-google2fa`.
///
/// Mirrors `pragmarx/google2fa-laravel`'s `config/google2fa.php` plus the core TOTP engine
/// settings.
///
/// ```
/// use laravel_rust_google2fa::{Algorithm, Google2FaConfig};
///
/// let config = Google2FaConfig::new()
///     .with_algorithm(Algorithm::Sha1)
///     .with_lifetime(30)
///     .with_forbid_old_passwords(true);
/// assert_eq!(config.lifetime(), 30);
/// assert!(config.forbid_old_passwords());
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Google2FaConfig {
    enabled: bool,
    lifetime: u64,
    keep_alive: bool,
    session_var: String,
    otp_input: String,
    window: u64,
    forbid_old_passwords: bool,
    throw_exceptions: bool,
    error_messages: ErrorMessages,
    algorithm: Algorithm,
    one_time_password_length: u32,
    key_regeneration: u64,
    enforce_google_authenticator_compatibility: bool,
    strip_code_whitespace: bool,
}

impl Default for Google2FaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            lifetime: 0,
            keep_alive: true,
            session_var: DEFAULT_SESSION_VAR.to_owned(),
            otp_input: DEFAULT_OTP_INPUT.to_owned(),
            window: DEFAULT_WINDOW,
            forbid_old_passwords: false,
            throw_exceptions: true,
            error_messages: ErrorMessages::default(),
            algorithm: Algorithm::Sha1,
            one_time_password_length: DEFAULT_OTP_LENGTH,
            key_regeneration: DEFAULT_KEY_REGENERATION,
            enforce_google_authenticator_compatibility: true,
            strip_code_whitespace: false,
        }
    }
}

impl Google2FaConfig {
    /// Creates a configuration with `pragmarx/google2fa-laravel` defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads environment overrides (`OTP_ENABLED`, `OTP_LIFETIME`, `OTP_KEEP_ALIVE`,
    /// `OTP_THROW_EXCEPTION`) on top of the package defaults.
    ///
    /// Mirrors the `env(...)` calls in `pragmarx/google2fa-laravel`'s `config/google2fa.php`.
    /// Values are parsed by [`Env::get`], so booleans accept `true`/`false`, `1`/`0`, `on`/`off`,
    /// `yes`/`no`, and `(true)`/`(false)` in any letter case. A value that doesn't parse keeps the
    /// default (which for `OTP_ENABLED` is `true`, so a typo never switches 2FA off) and is recorded
    /// for [`Env::validate`], which reports it when the application boots.
    ///
    /// ```
    /// use laravel::config::Env;
    /// use laravel_rust_google2fa::Google2FaConfig;
    ///
    /// let mut env = Env::from_process();
    /// env.set(vec![
    ///     ("OTP_ENABLED".to_owned(), "maybe".to_owned()),
    ///     ("OTP_KEEP_ALIVE".to_owned(), "off".to_owned()),
    /// ]);
    /// let config = Google2FaConfig::from_env(&env);
    /// assert!(config.enabled());
    /// assert!(!config.keep_alive());
    /// assert!(env.validate().is_err());
    /// ```
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let mut config = Self::default();
        if let Some(enabled) = env.get::<bool>("OTP_ENABLED") {
            config.enabled = enabled;
        }
        if let Some(lifetime) = env.get::<u64>("OTP_LIFETIME") {
            config.lifetime = lifetime;
        }
        if let Some(keep_alive) = env.get::<bool>("OTP_KEEP_ALIVE") {
            config.keep_alive = keep_alive;
        }
        if let Some(throw_exceptions) = env.get::<bool>("OTP_THROW_EXCEPTION") {
            config.throw_exceptions = throw_exceptions;
        }
        config
    }

    /// Enables or disables Google2FA middleware enforcement (`google2fa.enabled`).
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns whether Google2FA enforcement is enabled.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Sets the 2FA session lifetime in minutes (`0` = never expires; `google2fa.lifetime`).
    #[must_use]
    pub const fn with_lifetime(mut self, minutes: u64) -> Self {
        self.lifetime = minutes;
        self
    }

    /// Returns the 2FA session lifetime in minutes (`0` = eternal).
    #[must_use]
    pub const fn lifetime(&self) -> u64 {
        self.lifetime
    }

    /// Controls whether each authenticated request refreshes `auth_time` (`google2fa.keep_alive`).
    #[must_use]
    pub const fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.keep_alive = keep_alive;
        self
    }

    /// Returns whether `keep_alive` refreshes `auth_time` on authenticated requests.
    #[must_use]
    pub const fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    /// Sets the session key prefix (`google2fa.session_var`, default `"google2fa"`).
    #[must_use]
    pub fn with_session_var(mut self, session_var: impl Into<String>) -> Self {
        self.session_var = session_var.into();
        self
    }

    /// Returns the session key prefix.
    #[must_use]
    pub fn session_var(&self) -> &str {
        &self.session_var
    }

    /// Sets the request input name carrying the OTP code (`google2fa.otp_input`).
    #[must_use]
    pub fn with_otp_input(mut self, otp_input: impl Into<String>) -> Self {
        self.otp_input = otp_input.into();
        self
    }

    /// Returns the request input name carrying the OTP code.
    #[must_use]
    pub fn otp_input(&self) -> &str {
        &self.otp_input
    }

    /// Sets the OTP verification window (`0..=60`, `google2fa.window`).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::WindowTooLarge`] if `window > MAX_WINDOW`.
    pub fn with_window(mut self, window: u64) -> Result<Self, Google2FaError> {
        if window > MAX_WINDOW {
            return Err(Google2FaError::WindowTooLarge {
                window,
                max: MAX_WINDOW,
            });
        }
        self.window = window;
        Ok(self)
    }

    /// Returns the configured verification window.
    #[must_use]
    pub const fn window(&self) -> u64 {
        self.window
    }

    /// Enables or disables replay protection via stored OTP timestamp (`google2fa.forbid_old_passwords`).
    #[must_use]
    pub const fn with_forbid_old_passwords(mut self, forbid: bool) -> Self {
        self.forbid_old_passwords = forbid;
        self
    }

    /// Returns whether old/replayed OTPs are forbidden.
    #[must_use]
    pub const fn forbid_old_passwords(&self) -> bool {
        self.forbid_old_passwords
    }

    /// Configures whether empty OTP submissions raise an error (`google2fa.throw_exceptions`).
    #[must_use]
    pub const fn with_throw_exceptions(mut self, throw_exceptions: bool) -> Self {
        self.throw_exceptions = throw_exceptions;
        self
    }

    /// Returns whether `throw_exceptions` is enabled.
    #[must_use]
    pub const fn throw_exceptions(&self) -> bool {
        self.throw_exceptions
    }

    /// Replaces the error messages (`google2fa.error_messages`).
    #[must_use]
    pub fn with_error_messages(mut self, error_messages: ErrorMessages) -> Self {
        self.error_messages = error_messages;
        self
    }

    /// Returns the configured error messages.
    #[must_use]
    pub fn error_messages(&self) -> &ErrorMessages {
        &self.error_messages
    }

    /// Sets the HMAC digest algorithm (default [`Algorithm::Sha1`]).
    #[must_use]
    pub const fn with_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Returns the configured HMAC digest algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Sets the OTP digit count (`1..=10`, default `6`).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidOtpLength`] if `digits` is outside `1..=10`.
    pub fn with_one_time_password_length(mut self, digits: u32) -> Result<Self, Google2FaError> {
        if !(MIN_OTP_LENGTH..=MAX_OTP_LENGTH).contains(&digits) {
            return Err(Google2FaError::InvalidOtpLength { digits });
        }
        self.one_time_password_length = digits;
        Ok(self)
    }

    /// Returns the configured OTP digit count.
    #[must_use]
    pub const fn one_time_password_length(&self) -> u32 {
        self.one_time_password_length
    }

    /// Sets the TOTP regeneration period in seconds (`>= 1`, default `30`).
    ///
    /// # Errors
    ///
    /// Returns [`Google2FaError::InvalidPeriod`] if `seconds == 0`.
    pub fn with_key_regeneration(mut self, seconds: u64) -> Result<Self, Google2FaError> {
        if seconds == 0 {
            return Err(Google2FaError::InvalidPeriod);
        }
        self.key_regeneration = seconds;
        Ok(self)
    }

    /// Returns the configured TOTP regeneration period in seconds.
    #[must_use]
    pub const fn key_regeneration(&self) -> u64 {
        self.key_regeneration
    }

    /// Controls Google Authenticator power-of-two Base32 length enforcement (default `true`).
    #[must_use]
    pub const fn with_enforce_google_authenticator_compatibility(mut self, enforce: bool) -> Self {
        self.enforce_google_authenticator_compatibility = enforce;
        self
    }

    /// Returns whether Google Authenticator power-of-two enforcement is enabled.
    #[must_use]
    pub const fn enforce_google_authenticator_compatibility(&self) -> bool {
        self.enforce_google_authenticator_compatibility
    }

    /// Controls whether ASCII whitespace is stripped from candidate OTP codes (default `false`).
    #[must_use]
    pub const fn with_strip_code_whitespace(mut self, strip: bool) -> Self {
        self.strip_code_whitespace = strip;
        self
    }

    /// Returns whether ASCII whitespace is stripped from candidate OTP codes.
    #[must_use]
    pub const fn strip_code_whitespace(&self) -> bool {
        self.strip_code_whitespace
    }

    /// Builds a [`Google2Fa`] engine configured from this [`Google2FaConfig`].
    #[must_use]
    pub fn build_google2fa(&self) -> Google2Fa {
        // Every numeric field is validated on write, so building cannot fail.
        let mut engine = Google2Fa::new()
            .with_algorithm(self.algorithm)
            .with_enforce_google_authenticator_compatibility(self.enforce_google_authenticator_compatibility)
            .with_strip_code_whitespace(self.strip_code_whitespace);
        let _ = engine.set_window(self.window);
        let _ = engine.set_one_time_password_length(self.one_time_password_length);
        let _ = engine.set_key_regeneration(self.key_regeneration);
        engine
    }
}
