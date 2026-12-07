//! Session-backed and stateless two-factor `Authenticator` matching
//! `PragmaRX\Google2FALaravel\Support\Authenticator`.

use std::collections::BTreeMap;

use laravel::http::StatusCode;
use laravel::session::Session;
use laravel_rust_google2fa_core::Google2FaError;
use thiserror::Error;

use crate::Google2FaService;

/// Session sub-key storing whether 2FA passed (`auth_passed`).
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Constants::SESSION_AUTH_PASSED`.
pub const SESSION_AUTH_PASSED: &str = "auth_passed";

/// Session sub-key storing the Unix timestamp (seconds) of the last 2FA activity (`auth_time`).
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Constants::SESSION_AUTH_TIME`.
pub const SESSION_AUTH_TIME: &str = "auth_time";

/// Session sub-key storing the last verified TOTP time-step counter (`otp_timestamp`).
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Constants::SESSION_OTP_TIMESTAMP`.
pub const SESSION_OTP_TIMESTAMP: &str = "otp_timestamp";

/// Outcome of checking an incoming OTP submission.
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Constants::OTP_EMPTY`, `OTP_VALID`, and `OTP_INVALID`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OtpStatus {
    /// No OTP was provided or the input was empty (`Constants::OTP_EMPTY`).
    Empty,
    /// The submitted OTP verified against the user's secret (`Constants::OTP_VALID`).
    Valid,
    /// A non-empty OTP was submitted but did not match (`Constants::OTP_INVALID`).
    Invalid,
}

impl OtpStatus {
    /// Returns PHP's string representation (`"empty"`, `"valid"`, or `"invalid"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }
}

/// Errors produced by [`Authenticator`] verification operations.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AuthenticatorError {
    /// Underlying TOTP/Base32 validation error.
    #[error(transparent)]
    Core(#[from] Google2FaError),

    /// Empty OTP received while `throw_exceptions` was requested via [`Authenticator::require_one_time_password`].
    ///
    /// Mirrors `PragmaRX\Google2FALaravel\Exceptions\InvalidOneTimePassword`.
    #[error("{0}")]
    EmptyOneTimePassword(String),
}

/// Storage contract used by [`Authenticator`] to persist 2FA state across requests.
///
/// Implemented for Laravel sessions via [`LaravelSessionStore`], in-memory maps via
/// [`MemorySessionStore`], and stateless API requests via [`NoopSessionStore`].
pub trait TwoFactorSession {
    /// Reads a boolean flag stored under `key`.
    fn get_bool(&self, key: &str) -> Option<bool>;

    /// Writes a boolean flag under `key`.
    fn put_bool(&mut self, key: &str, value: bool);

    /// Reads an unsigned 64-bit integer stored under `key`.
    fn get_u64(&self, key: &str) -> Option<u64>;

    /// Writes an unsigned 64-bit integer under `key`.
    fn put_u64(&mut self, key: &str, value: u64);

    /// Removes `key` from the session.
    fn forget(&mut self, key: &str);
}

/// Adapter backing [`TwoFactorSession`] with a live `laravel::session::Session`.
#[derive(Debug)]
pub struct LaravelSessionStore<'a> {
    session: &'a Session,
}

impl<'a> LaravelSessionStore<'a> {
    /// Wraps a `laravel::session::Session` reference.
    #[must_use]
    pub const fn new(session: &'a Session) -> Self {
        Self { session }
    }
}

impl TwoFactorSession for LaravelSessionStore<'_> {
    fn get_bool(&self, key: &str) -> Option<bool> {
        self.session.get::<bool>(key)
    }

    fn put_bool(&mut self, key: &str, value: bool) {
        self.session.put(key, value);
    }

    fn get_u64(&self, key: &str) -> Option<u64> {
        self.session.get::<u64>(key)
    }

    fn put_u64(&mut self, key: &str, value: u64) {
        self.session.put(key, value);
    }

    fn forget(&mut self, key: &str) {
        self.session.forget(key);
    }
}

/// In-memory [`TwoFactorSession`] for unit tests and embedded workflows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemorySessionStore {
    bools: BTreeMap<String, bool>,
    ints: BTreeMap<String, u64>,
}

impl MemorySessionStore {
    /// Creates an empty in-memory session store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl TwoFactorSession for MemorySessionStore {
    fn get_bool(&self, key: &str) -> Option<bool> {
        self.bools.get(key).copied()
    }

    fn put_bool(&mut self, key: &str, value: bool) {
        self.bools.insert(key.to_owned(), value);
    }

    fn get_u64(&self, key: &str) -> Option<u64> {
        self.ints.get(key).copied()
    }

    fn put_u64(&mut self, key: &str, value: u64) {
        self.ints.insert(key.to_owned(), value);
    }

    fn forget(&mut self, key: &str) {
        self.bools.remove(key);
        self.ints.remove(key);
    }
}

/// No-op [`TwoFactorSession`] for stateless API authentication (`MiddlewareStateless`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSessionStore;

impl TwoFactorSession for NoopSessionStore {
    fn get_bool(&self, _key: &str) -> Option<bool> {
        None
    }

    fn put_bool(&mut self, _key: &str, _value: bool) {}

    fn get_u64(&self, _key: &str) -> Option<u64> {
        None
    }

    fn put_u64(&mut self, _key: &str, _value: u64) {}

    fn forget(&mut self, _key: &str) {}
}

/// Session-backed or stateless two-factor authentication coordinator.
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Authenticator`.
///
/// ```
/// use laravel_rust_google2fa::{
///     Authenticator, Google2FaConfig, Google2FaService, MemorySessionStore, OtpStatus,
/// };
///
/// let service = Google2FaService::new(Google2FaConfig::new());
/// let mut session = MemorySessionStore::new();
/// let mut auth = Authenticator::boot(&service, &mut session);
///
/// let secret = "ADUMJO5634NPDEKW";
/// let now = 786_402_000;
/// assert!(!auth.is_authenticated(Some(secret), None, now)?);
/// assert_eq!(auth.check_otp(secret, Some("512396"), now)?, OtpStatus::Valid);
/// assert!(auth.is_authenticated(Some(secret), None, now + 10)?);
/// # Ok::<(), laravel_rust_google2fa::AuthenticatorError>(())
/// ```
#[derive(Debug)]
pub struct Authenticator<'a, S: TwoFactorSession> {
    service: &'a Google2FaService,
    session: &'a mut S,
    stateless: bool,
}

impl<'a, S: TwoFactorSession> Authenticator<'a, S> {
    /// Boots a session-backed authenticator (`Authenticator::boot($request)`).
    #[must_use]
    pub fn boot(service: &'a Google2FaService, session: &'a mut S) -> Self {
        Self {
            service,
            session,
            stateless: false,
        }
    }

    /// Boots a stateless authenticator that ignores session storage (`Authenticator::bootStateless($request)`).
    #[must_use]
    pub fn boot_stateless(service: &'a Google2FaService, session: &'a mut S) -> Self {
        Self {
            service,
            session,
            stateless: true,
        }
    }

    /// Switches stateless mode on or off (`setStateless`).
    pub fn set_stateless(&mut self, stateless: bool) -> &mut Self {
        self.stateless = stateless;
        self
    }

    /// Returns whether this authenticator operates in stateless mode.
    #[must_use]
    pub const fn is_stateless(&self) -> bool {
        self.stateless
    }

    /// Returns `true` when the user has a non-empty 2FA secret configured (`isActivated`).
    #[must_use]
    pub fn is_activated(user_secret: Option<&str>) -> bool {
        user_secret.is_some_and(|secret| !secret.is_empty())
    }

    /// Builds a namespaced session key `{session_var}.{sub_key}`.
    #[must_use]
    pub fn session_key(&self, sub_key: &str) -> String {
        let prefix = self.service.config().session_var();
        if sub_key.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}.{sub_key}")
        }
    }

    /// Marks the current session as 2FA-authenticated at `now_unix_secs` (`login`).
    pub fn login(&mut self, now_unix_secs: u64) {
        if self.stateless {
            return;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let time_key = self.session_key(SESSION_AUTH_TIME);
        self.session.put_bool(&passed_key, true);
        self.session.put_u64(&time_key, now_unix_secs);
    }

    /// Clears all Google2FA session state (`logout`).
    pub fn logout(&mut self) {
        if self.stateless {
            return;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let time_key = self.session_key(SESSION_AUTH_TIME);
        let otp_ts_key = self.session_key(SESSION_OTP_TIMESTAMP);
        self.session.forget(&passed_key);
        self.session.forget(&time_key);
        self.session.forget(&otp_ts_key);
    }

    /// Registers a 2FA login when the user authenticated via a "remember me" cookie,
    /// mirroring PHP's `Listeners\LoginViaRemember`.
    pub fn login_via_remember(&mut self, via_remember: bool, user_secret: Option<&str>, now_unix_secs: u64) {
        if via_remember && Self::is_activated(user_secret) {
            self.login(now_unix_secs);
        }
    }

    /// Checks whether the session's 2FA authentication has expired relative to `now_unix_secs`.
    ///
    /// When `lifetime > 0` and elapsed whole minutes strictly exceed `lifetime`, logs out the
    /// session and returns `true`. Otherwise refreshes `auth_time` if `keep_alive` is enabled and
    /// returns `false`.
    ///
    /// Mirrors PHP's `Google2FA::passwordExpired()`.
    pub fn password_expired(&mut self, now_unix_secs: u64) -> bool {
        let lifetime = self.service.config().lifetime();
        if lifetime != 0 {
            let time_key = self.session_key(SESSION_AUTH_TIME);
            let Some(last_auth_secs) = self.session.get_u64(&time_key) else {
                self.logout();
                return true;
            };
            let elapsed_minutes = now_unix_secs.saturating_sub(last_auth_secs) / 60;
            if elapsed_minutes > lifetime {
                self.logout();
                return true;
            }
        }

        if !self.stateless && self.service.config().keep_alive() {
            let time_key = self.session_key(SESSION_AUTH_TIME);
            self.session.put_u64(&time_key, now_unix_secs);
        }

        false
    }

    /// Returns `true` if the session already passed 2FA and has not expired
    /// (`twoFactorAuthStillValid`).
    pub fn two_factor_auth_still_valid(&mut self, now_unix_secs: u64) -> bool {
        if self.stateless {
            return false;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let passed = self.session.get_bool(&passed_key).unwrap_or(false);
        passed && !self.password_expired(now_unix_secs)
    }

    /// Returns `true` if the request may bypass OTP verification (`canPassWithoutCheckingOTP`):
    /// Google2FA disabled, guest/no secret, or an unexpired 2FA session.
    pub fn can_pass_without_checking_otp(&mut self, user_secret: Option<&str>, now_unix_secs: u64) -> bool {
        !self.service.config().enabled()
            || !Self::is_activated(user_secret)
            || self.two_factor_auth_still_valid(now_unix_secs)
    }

    /// Verifies `otp` against `secret` at `now_unix_secs`, enforcing replay protection when
    /// `forbid_old_passwords` is enabled (`verifyGoogle2FA`).
    ///
    /// Returns `Ok(Some(matched_counter))` on success, or `Ok(None)` on mismatch.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `secret` is invalid.
    pub fn verify_google2fa(
        &self,
        secret: &str,
        otp: &str,
        now_unix_secs: u64,
    ) -> Result<Option<u64>, Google2FaError> {
        let old_timestamp = if !self.stateless && self.service.config().forbid_old_passwords() {
            let key = self.session_key(SESSION_OTP_TIMESTAMP);
            self.session.get_u64(&key)
        } else {
            None
        };

        self.service
            .verify_key_newer_at(secret, otp, old_timestamp, None, now_unix_secs)
    }

    /// Reads and validates a non-empty OTP string, returning
    /// [`AuthenticatorError::EmptyOneTimePassword`] when empty and `throw_exceptions` is `true`.
    ///
    /// Mirrors PHP's `Authenticator::getOneTimePassword()`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::EmptyOneTimePassword`] when `otp_input` is empty and
    /// `config.throw_exceptions()` is `true`.
    pub fn require_one_time_password<'b>(
        &self,
        otp_input: Option<&'b str>,
    ) -> Result<Option<&'b str>, AuthenticatorError> {
        match otp_input {
            Some(code) if !code.is_empty() => Ok(Some(code)),
            _ => {
                if self.service.config().throw_exceptions() {
                    Err(AuthenticatorError::EmptyOneTimePassword(
                        self.service.config().error_messages().cannot_be_empty.clone(),
                    ))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Evaluates a submitted OTP against `user_secret` at `now_unix_secs` (`checkOTP`).
    ///
    /// On [`OtpStatus::Valid`], records the login and (when `forbid_old_passwords` is enabled)
    /// persists the matched time-step counter in the session.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid.
    pub fn check_otp(
        &mut self,
        user_secret: &str,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<OtpStatus, AuthenticatorError> {
        let Some(code) = otp_input.filter(|c| !c.is_empty()) else {
            return Ok(OtpStatus::Empty);
        };

        if let Some(matched_step) = self.verify_google2fa(user_secret, code, now_unix_secs)? {
            if !self.stateless && self.service.config().forbid_old_passwords() {
                let ts_key = self.session_key(SESSION_OTP_TIMESTAMP);
                self.session.put_u64(&ts_key, matched_step);
            }
            self.login(now_unix_secs);
            Ok(OtpStatus::Valid)
        } else {
            Ok(OtpStatus::Invalid)
        }
    }

    /// Checks whether the current request is authenticated via 2FA (`isAuthenticated`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid.
    pub fn is_authenticated(
        &mut self,
        user_secret: Option<&str>,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<bool, AuthenticatorError> {
        if self.can_pass_without_checking_otp(user_secret, now_unix_secs) {
            return Ok(true);
        }
        let Some(secret) = user_secret else {
            return Ok(true);
        };
        Ok(self.check_otp(secret, otp_input, now_unix_secs)? == OtpStatus::Valid)
    }

    /// Computes the HTTP challenge status code matching PHP's `Response::makeStatusCode()`:
    /// `200 OK` for `GET` or valid OTP, `400 Bad Request` for empty OTP, and
    /// `422 Unprocessable Entity` for invalid OTP.
    #[must_use]
    pub const fn make_challenge_status(is_get: bool, otp_status: OtpStatus) -> StatusCode {
        if is_get || matches!(otp_status, OtpStatus::Valid) {
            StatusCode::OK
        } else if matches!(otp_status, OtpStatus::Empty) {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        }
    }

    /// Returns the configured error message for `status` (`getErrorBagForStatusCode`).
    #[must_use]
    pub fn error_message_for_status(&self, status: StatusCode) -> &str {
        self.service.config().error_messages().for_status(status)
    }
}
