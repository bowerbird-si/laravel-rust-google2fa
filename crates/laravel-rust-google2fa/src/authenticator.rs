//! Session-backed and stateless two-factor `Authenticator` matching
//! `PragmaRX\Google2FALaravel\Support\Authenticator`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use laravel::auth::Authenticatable;
use laravel::http::StatusCode;
use laravel::session::Session;
use laravel_rust_google2fa_core::Google2FaError;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

use crate::{Google2FaService, HasTwoFactorSecret};

/// Process-local lock serializing conditional counter advances on shared [`Session`] handles.
static SESSION_COUNTER_LOCK: Mutex<()> = Mutex::new(());

/// Encodes an [`Authenticatable`] user's ID into the canonical subject string shared by
/// [`Google2FaMiddleware`](crate::Google2FaMiddleware) and [`Authenticator`] remember-me helpers.
///
/// # Errors
///
/// Returns a `laravel::Error` if serializing `user.auth_id()` to JSON fails.
pub fn user_subject<U: Authenticatable>(user: &U) -> laravel::Result<String> {
    serde_json::to_string(&user.auth_id())
        .map_err(|err| laravel::Error::msg(format!("failed to serialize authenticatable user id: {err}")))
}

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

/// Computes a domain-separated SHA-256 digest binding a 2FA session approval to an authenticated
/// subject identifier and the decoded raw TOTP key bytes.
///
/// Storing this digest prevents a cached 2FA approval from surviving an account switch or secret
/// rotation without placing any secret material in session storage.
pub(crate) fn compute_auth_binding(subject: &str, raw_secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"laravel-rust-google2fa:auth-binding:v1\0");
    hasher.update((subject.len() as u64).to_be_bytes());
    hasher.update(subject.as_bytes());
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

    /// Atomically writes `value` under `key` only when no counter is stored yet or the stored
    /// counter is strictly less than `value`.
    ///
    /// Returns `true` when the counter advanced, or `false` when an equal or newer counter was
    /// already recorded (blocking concurrent replay within the same session). Implementors must
    /// provide atomic conditional-advance semantics appropriate to their backing store.
    fn advance_u64_if_greater(&mut self, key: &str, value: u64) -> bool;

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

    fn advance_u64_if_greater(&mut self, key: &str, value: u64) -> bool {
        if self.ints.get(key).is_some_and(|&existing| value <= existing) {
            return false;
        }
        self.ints.insert(key.to_owned(), value);
        true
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

    fn advance_u64_if_greater(&mut self, _key: &str, _value: u64) -> bool {
        true
    }

    fn forget(&mut self, _key: &str) {}
}

/// Session-backed or stateless two-factor authentication coordinator.
///
/// Mirrors `PragmaRX\Google2FALaravel\Support\Authenticator`, binding every cached approval in the
/// session to both the authenticated subject identifier and the active TOTP secret.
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
/// let subject = "user-1";
/// let secret = "ADUMJO5634NPDEKW";
/// let now = 786_402_000;
/// assert!(!auth.is_authenticated(subject, Some(secret), None, now)?);
/// assert_eq!(auth.check_otp(subject, secret, Some("512396"), now)?, OtpStatus::Valid);
/// assert!(auth.is_authenticated(subject, Some(secret), None, now + 10)?);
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
    pub fn binding_for(&self, subject: &str, user_secret: &str) -> Result<String, Google2FaError> {
        let raw = self.service.google2fa().base32_decode(user_secret)?;
        Ok(compute_auth_binding(subject, &raw))
    }

    /// Marks the current session as 2FA-authenticated for `(subject, user_secret)` at
    /// `now_unix_secs` (`login`).
    ///
    /// Validates `user_secret` first and clears any stale approval if `user_secret` is malformed.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `user_secret` is invalid Base32.
    pub fn login(
        &mut self,
        subject: &str,
        user_secret: &str,
        now_unix_secs: u64,
    ) -> Result<(), Google2FaError> {
        let binding = match self.binding_for(subject, user_secret) {
            Ok(binding) => binding,
            Err(err) => {
                self.logout();
                return Err(err);
            }
        };
        self.login_bound(&binding, now_unix_secs);
        Ok(())
    }

    fn login_bound(&mut self, binding: &str, now_unix_secs: u64) {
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

    /// Registers a subject- and secret-bound 2FA login when the user authenticated via a
    /// "remember me" cookie, mirroring PHP's `Listeners\LoginViaRemember`.
    ///
    /// Pass [`user_subject`] as `subject` (or call [`Self::login_via_remember_user`]) so the
    /// stored binding matches [`Google2FaMiddleware`](crate::Google2FaMiddleware). Clears stale
    /// approval when `user_secret` is absent or malformed.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `via_remember` is `true` and `user_secret` is non-empty
    /// but invalid Base32.
    pub fn login_via_remember(
        &mut self,
        via_remember: bool,
        subject: &str,
        user_secret: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<bool, Google2FaError> {
        let Some(secret) = user_secret.filter(|s| !s.is_empty()) else {
            self.logout();
            return Ok(false);
        };
        if !via_remember {
            return Ok(false);
        }
        self.login(subject, secret, now_unix_secs)?;
        Ok(true)
    }

    /// Registers a bound 2FA login for an [`Authenticatable`] + [`HasTwoFactorSecret`] user who
    /// signed in via a "remember me" cookie, using the exact subject encoding expected by
    /// [`Google2FaMiddleware`](crate::Google2FaMiddleware).
    ///
    /// # Errors
    ///
    /// Returns a `laravel::Error` if serializing the user ID fails or the stored secret is invalid.
    pub fn login_via_remember_user<U>(
        &mut self,
        via_remember: bool,
        user: &U,
        now_unix_secs: u64,
    ) -> laravel::Result<bool>
    where
        U: Authenticatable + HasTwoFactorSecret,
    {
        let subject = user_subject(user)?;
        self.login_via_remember(via_remember, &subject, user.google2fa_secret(), now_unix_secs)
            .map_err(laravel::Error::from)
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

    /// Returns `Ok(true)` if the session already passed 2FA for `(subject, user_secret)` and has
    /// not expired (`twoFactorAuthStillValid`).
    ///
    /// Validates `user_secret` before trusting cached approval, clearing stale session state on
    /// malformed secret, account switch, or secret rotation.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `user_secret` is invalid Base32 (after clearing stale
    /// approval).
    pub fn two_factor_auth_still_valid(
        &mut self,
        subject: &str,
        user_secret: &str,
        now_unix_secs: u64,
    ) -> Result<bool, Google2FaError> {
        let binding = match self.binding_for(subject, user_secret) {
            Ok(binding) => binding,
            Err(err) => {
                self.logout();
                return Err(err);
            }
        };
        Ok(self.two_factor_auth_still_valid_for(&binding, now_unix_secs))
    }

    pub(crate) fn two_factor_auth_still_valid_for(&mut self, binding: &str, now_unix_secs: u64) -> bool {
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

    /// Returns `Ok(true)` if the request may bypass OTP verification (`canPassWithoutCheckingOTP`):
    /// Google2FA disabled, unenrolled user (clearing any stale session approval first), or an
    /// unexpired 2FA session bound to `(subject, user_secret)`.
    ///
    /// # Errors
    ///
    /// Returns a [`Google2FaError`] if `user_secret` is non-empty but malformed (after clearing
    /// stale session approval).
    pub fn can_pass_without_checking_otp(
        &mut self,
        subject: &str,
        user_secret: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<bool, Google2FaError> {
        let Some(secret) = user_secret.filter(|s| !s.is_empty()) else {
            self.logout();
            return Ok(true);
        };
        if !self.service.config().enabled() {
            return Ok(true);
        }
        self.two_factor_auth_still_valid(subject, secret, now_unix_secs)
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

    /// Evaluates a submitted OTP against `user_secret` for `subject` at `now_unix_secs` (`checkOTP`).
    ///
    /// On [`OtpStatus::Valid`], records a `(subject, user_secret)`-bound login and (when
    /// `forbid_old_passwords` is enabled) atomically advances the verified time-step counter in
    /// the session store. Clears stale session state if `user_secret` is malformed or belongs to a
    /// different account/credential.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is invalid.
    pub fn check_otp(
        &mut self,
        subject: &str,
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

    /// Checks whether the current request is authenticated via 2FA for `subject` (`isAuthenticated`).
    ///
    /// Clears stale session approval when `user_secret` is absent/empty (unenrolled) or malformed,
    /// validates `user_secret` before honoring any cached session approval, and binds approvals to
    /// `(subject, user_secret)`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthenticatorError::Core`] if `user_secret` is non-empty but invalid.
    pub fn is_authenticated(
        &mut self,
        subject: &str,
        user_secret: Option<&str>,
        otp_input: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<bool, AuthenticatorError> {
        let Some(secret) = user_secret.filter(|s| !s.is_empty()) else {
            self.logout();
            return Ok(true);
        };
        if !self.service.config().enabled() {
            return Ok(true);
        }
        if self.two_factor_auth_still_valid(subject, secret, now_unix_secs)? {
            return Ok(true);
        }
        Ok(self.check_otp(subject, secret, otp_input, now_unix_secs)? == OtpStatus::Valid)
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
