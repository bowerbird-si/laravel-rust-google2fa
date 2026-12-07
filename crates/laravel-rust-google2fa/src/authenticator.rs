//! Session-backed and stateless two-factor `Authenticator` matching
//! `PragmaRX\Google2FALaravel\Support\Authenticator`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use laravel::http::StatusCode;
use laravel::session::Session;
use laravel_rust_google2fa_core::Google2FaError;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

use crate::Google2FaService;

/// Process-local lock serializing conditional counter advances on shared [`Session`] handles.
static SESSION_COUNTER_LOCK: Mutex<()> = Mutex::new(());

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

/// Session sub-key storing the cryptographic digest binding a 2FA approval to the authenticated
/// account and active TOTP secret (`auth_binding`).
pub const SESSION_AUTH_BINDING: &str = "auth_binding";

/// Computes a domain-separated SHA-256 digest binding a 2FA session approval to an optional
/// authenticated subject identifier and the decoded raw TOTP key bytes.
///
/// Storing this digest prevents a cached 2FA approval from surviving an account switch or secret
/// rotation without placing any secret material in session storage.
pub(crate) fn compute_auth_binding(subject: Option<&str>, raw_secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"laravel-rust-google2fa:auth-binding:v1\0");
    match subject {
        Some(id) => {
            hasher.update([1u8]);
            hasher.update((id.len() as u64).to_be_bytes());
            hasher.update(id.as_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.update((raw_secret.len() as u64).to_be_bytes());
    hasher.update(raw_secret);

    let mut digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for &byte in &digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    digest.as_mut_slice().zeroize();
    hex
}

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

    /// Reads a string stored under `key`.
    fn get_str(&self, key: &str) -> Option<String>;

    /// Writes a string under `key`.
    fn put_str(&mut self, key: &str, value: &str);

    /// Conditionally writes `value` under `key` only when no counter is stored yet or the stored
    /// counter is strictly less than `value`.
    ///
    /// Returns `true` when the counter advanced, or `false` when an equal or newer counter was
    /// already recorded (blocking concurrent replay within the same session).
    fn advance_u64_if_greater(&mut self, key: &str, value: u64) -> bool {
        if self.get_u64(key).is_some_and(|existing| value <= existing) {
            return false;
        }
        self.put_u64(key, value);
        true
    }

    /// Removes `key` from the session.
    fn forget(&mut self, key: &str);
}

/// Adapter backing [`TwoFactorSession`] with a live `laravel::session::Session`.
///
/// [`TwoFactorSession::advance_u64_if_greater`] serializes updates across threads sharing a cloned
/// [`Session`] handle. Note that standard Laravel session drivers load and save snapshots per HTTP
/// request; strict cross-request single-use replay prevention across concurrent HTTP requests
/// requires serialized session locking or persisting the verified counter atomically in your
/// database via [`Google2FaService::verify_key_newer`].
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

    fn get_str(&self, key: &str) -> Option<String> {
        self.session.get::<String>(key)
    }

    fn put_str(&mut self, key: &str, value: &str) {
        self.session.put(key, value);
    }

    fn advance_u64_if_greater(&mut self, key: &str, value: u64) -> bool {
        let _guard = SESSION_COUNTER_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self
            .session
            .get::<u64>(key)
            .is_some_and(|existing| value <= existing)
        {
            return false;
        }
        self.session.put(key, value);
        true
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
    strings: BTreeMap<String, String>,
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

    fn get_str(&self, key: &str) -> Option<String> {
        self.strings.get(key).cloned()
    }

    fn put_str(&mut self, key: &str, value: &str) {
        self.strings.insert(key.to_owned(), value.to_owned());
    }

    fn forget(&mut self, key: &str) {
        self.bools.remove(key);
        self.ints.remove(key);
        self.strings.remove(key);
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

    fn get_str(&self, _key: &str) -> Option<String> {
        None
    }

    fn put_str(&mut self, _key: &str, _value: &str) {}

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

    /// Validates `user_secret` and computes the session binding digest for `(subject, user_secret)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `user_secret` is invalid Base32.
    pub fn binding_for(&self, subject: Option<&str>, user_secret: &str) -> Result<String, Google2FaError> {
        let raw = self.service.google2fa().base32_decode(user_secret)?;
        Ok(compute_auth_binding(subject, &raw))
    }

    /// Marks the current session as 2FA-authenticated at `now_unix_secs` (`login`).
    pub fn login(&mut self, now_unix_secs: u64) {
        if self.stateless {
            return;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let time_key = self.session_key(SESSION_AUTH_TIME);
        let binding_key = self.session_key(SESSION_AUTH_BINDING);
        self.session.put_bool(&passed_key, true);
        self.session.put_u64(&time_key, now_unix_secs);
        self.session.forget(&binding_key);
    }

    /// Marks the current session as 2FA-authenticated at `now_unix_secs` and binds the approval to
    /// `binding` (computed from the authenticated user ID and active TOTP secret).
    pub fn login_bound(&mut self, binding: &str, now_unix_secs: u64) {
        if self.stateless {
            return;
        }
        let binding_key = self.session_key(SESSION_AUTH_BINDING);
        if let Some(existing) = self.session.get_str(&binding_key)
            && !bool::from(existing.as_bytes().ct_eq(binding.as_bytes()))
        {
            let otp_ts_key = self.session_key(SESSION_OTP_TIMESTAMP);
            self.session.forget(&otp_ts_key);
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let time_key = self.session_key(SESSION_AUTH_TIME);
        self.session.put_bool(&passed_key, true);
        self.session.put_u64(&time_key, now_unix_secs);
        self.session.put_str(&binding_key, binding);
    }

    /// Clears all Google2FA session state (`logout`).
    pub fn logout(&mut self) {
        if self.stateless {
            return;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let time_key = self.session_key(SESSION_AUTH_TIME);
        let otp_ts_key = self.session_key(SESSION_OTP_TIMESTAMP);
        let binding_key = self.session_key(SESSION_AUTH_BINDING);
        self.session.forget(&passed_key);
        self.session.forget(&time_key);
        self.session.forget(&otp_ts_key);
        self.session.forget(&binding_key);
    }

    /// Registers a 2FA login when the user authenticated via a "remember me" cookie,
    /// mirroring PHP's `Listeners\LoginViaRemember`.
    ///
    /// Validates `user_secret` and binds the session approval to that secret; an invalid secret
    /// does not mark the session authenticated.
    pub fn login_via_remember(&mut self, via_remember: bool, user_secret: Option<&str>, now_unix_secs: u64) {
        self.login_via_remember_for(via_remember, None, user_secret, now_unix_secs);
    }

    /// Registers a subject- and secret-bound 2FA login for a "remember me" authentication.
    pub fn login_via_remember_for(
        &mut self,
        via_remember: bool,
        subject: Option<&str>,
        user_secret: Option<&str>,
        now_unix_secs: u64,
    ) {
        if via_remember
            && let Some(secret) = user_secret.filter(|s| !s.is_empty())
            && let Ok(binding) = self.binding_for(subject, secret)
        {
            self.login_bound(&binding, now_unix_secs);
        }
    }

    /// Checks whether the session's 2FA authentication has expired relative to `now_unix_secs`.
    ///
    /// When `lifetime > 0` and the absolute difference in whole minutes between `now_unix_secs`
    /// and `auth_time` strictly exceeds `lifetime` (matching PHP's `Carbon::diffInMinutes(..., true)`
    /// so clock rollbacks cannot extend a finite lifetime), logs out the session and returns `true`.
    /// Otherwise refreshes `auth_time` if `keep_alive` is enabled and returns `false`.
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
            let elapsed_minutes = now_unix_secs.abs_diff(last_auth_secs) / 60;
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

    /// Returns `true` if the session already passed 2FA for `binding` and has not expired.
    ///
    /// When a cached approval exists without a matching binding (for example after an account
    /// switch or secret rotation), clears all stale 2FA session keys and returns `false`.
    pub fn two_factor_auth_still_valid_for(&mut self, binding: &str, now_unix_secs: u64) -> bool {
        if self.stateless {
            return false;
        }
        let passed_key = self.session_key(SESSION_AUTH_PASSED);
        let passed = self.session.get_bool(&passed_key).unwrap_or(false);
        if !passed {
            return false;
        }
        let binding_key = self.session_key(SESSION_AUTH_BINDING);
        let matches = self
            .session
            .get_str(&binding_key)
            .is_some_and(|stored| bool::from(stored.as_bytes().ct_eq(binding.as_bytes())));
        if !matches {
            self.logout();
            return false;
        }
        !self.password_expired(now_unix_secs)
    }

    /// Returns `true` if the request may bypass OTP verification (`canPassWithoutCheckingOTP`):
    /// Google2FA disabled, guest/no secret, or an unexpired 2FA session bound to `user_secret`.
    ///
    /// Clears stale session approval and returns `false` if `user_secret` is malformed or does not
    /// match the session's stored credential binding.
    pub fn can_pass_without_checking_otp(&mut self, user_secret: Option<&str>, now_unix_secs: u64) -> bool {
        if !self.service.config().enabled() || !Self::is_activated(user_secret) {
            return true;
        }
        let Some(secret) = user_secret else {
            return true;
        };
        let Ok(binding) = self.binding_for(None, secret) else {
            self.logout();
            return false;
        };
        self.two_factor_auth_still_valid_for(&binding, now_unix_secs)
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
    /// On [`OtpStatus::Valid`], records a secret-bound login and (when `forbid_old_passwords` is
    /// enabled) atomically advances the verified time-step counter in the session store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid (clearing any stale 2FA
    /// session approval first).
    pub fn check_otp(
        &mut self,
        user_secret: &str,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<OtpStatus, AuthenticatorError> {
        self.check_otp_for(None, user_secret, otp_input, now_unix_secs)
    }

    /// Evaluates a submitted OTP against `user_secret` for `subject` at `now_unix_secs`.
    ///
    /// Binds the resulting session approval to `(subject, user_secret)` and clears stale session
    /// state if the stored secret is malformed or belongs to a different account/credential.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid.
    pub fn check_otp_for(
        &mut self,
        subject: Option<&str>,
        user_secret: &str,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<OtpStatus, AuthenticatorError> {
        let binding = match self.binding_for(subject, user_secret) {
            Ok(binding) => binding,
            Err(err) => {
                self.logout();
                return Err(err.into());
            }
        };

        if !self.stateless {
            let binding_key = self.session_key(SESSION_AUTH_BINDING);
            if let Some(existing) = self.session.get_str(&binding_key)
                && !bool::from(existing.as_bytes().ct_eq(binding.as_bytes()))
            {
                self.logout();
            }
        }

        let Some(code) = otp_input.filter(|c| !c.is_empty()) else {
            return Ok(OtpStatus::Empty);
        };

        if let Some(matched_step) = self.verify_google2fa(user_secret, code, now_unix_secs)? {
            if !self.stateless && self.service.config().forbid_old_passwords() {
                let ts_key = self.session_key(SESSION_OTP_TIMESTAMP);
                if !self.session.advance_u64_if_greater(&ts_key, matched_step) {
                    return Ok(OtpStatus::Invalid);
                }
            }
            self.login_bound(&binding, now_unix_secs);
            Ok(OtpStatus::Valid)
        } else {
            Ok(OtpStatus::Invalid)
        }
    }

    /// Checks whether the current request is authenticated via 2FA (`isAuthenticated`).
    ///
    /// Validates `user_secret` before honoring any cached session approval and binds approvals to
    /// the active secret.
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
        self.is_authenticated_for(None, user_secret, otp_input, now_unix_secs)
    }

    /// Checks whether the current request is authenticated via 2FA for `subject`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid.
    pub fn is_authenticated_for(
        &mut self,
        subject: Option<&str>,
        user_secret: Option<&str>,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<bool, AuthenticatorError> {
        if !self.service.config().enabled() || !Self::is_activated(user_secret) {
            return Ok(true);
        }
        let Some(secret) = user_secret else {
            return Ok(true);
        };
        let binding = match self.binding_for(subject, secret) {
            Ok(binding) => binding,
            Err(err) => {
                self.logout();
                return Err(err.into());
            }
        };
        if self.two_factor_auth_still_valid_for(&binding, now_unix_secs) {
            return Ok(true);
        }
        Ok(self.check_otp_for(subject, secret, otp_input, now_unix_secs)? == OtpStatus::Valid)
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
