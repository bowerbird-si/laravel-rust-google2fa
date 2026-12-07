//! Laravel for Rust `0.2` service, service provider, and HTTP middleware.

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::{Json, Method, Middleware, Next, Request, Response, StatusCode, header};
use laravel_rust_google2fa_core::{DEFAULT_SECRET_KEY_LENGTH, Google2Fa, Google2FaError};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::authenticator::{
    Authenticator, LaravelSessionStore, NoopSessionStore, OtpStatus, compute_auth_binding, user_subject,
};
use crate::config::Google2FaConfig;

/// Trait implemented by application user models that store a Google2FA Base32 secret.
///
/// Rust-typed equivalent of `pragmarx/google2fa-laravel`'s dynamic `otp_secret_column` lookup.
pub trait HasTwoFactorSecret {
    /// Returns the user's Base32 TOTP secret, or `None` if 2FA is not activated for this user.
    fn google2fa_secret(&self) -> Option<&str>;
}

/// Application-scoped service binding [`Google2FaConfig`] and [`Google2Fa`].
///
/// Registered as a singleton by [`Google2FaServiceProvider`], mirroring PHP's
/// `pragmarx.google2fa` container binding.
///
/// ```
/// use laravel_rust_google2fa::{Google2FaConfig, Google2FaService};
///
/// let service = Google2FaService::new(Google2FaConfig::new());
/// let secret = service.generate_secret_key(32)?;
/// assert_eq!(secret.len(), 32);
/// # Ok::<(), laravel_rust_google2fa::Google2FaError>(())
/// ```
#[derive(Clone, Debug)]
pub struct Google2FaService {
    config: Google2FaConfig,
    engine: Google2Fa,
}

impl Google2FaService {
    /// Creates a service from the supplied [`Google2FaConfig`].
    #[must_use]
    pub fn new(config: Google2FaConfig) -> Self {
        let engine = config.build_google2fa();
        Self { config, engine }
    }

    /// Returns the active [`Google2FaConfig`].
    #[must_use]
    pub const fn config(&self) -> &Google2FaConfig {
        &self.config
    }

    /// Returns the configured [`Google2Fa`] core engine.
    #[must_use]
    pub const fn google2fa(&self) -> &Google2Fa {
        &self.engine
    }

    /// Generates a cryptographically random Base32 secret key of `length` characters.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::generate_secret_key`].
    pub fn generate_secret_key(&self, length: usize) -> Result<String, Google2FaError> {
        self.engine.generate_secret_key(length)
    }

    /// Generates a cryptographically random Base32 secret key of default length (`32` chars).
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::generate_secret_key`].
    pub fn generate_default_secret_key(&self) -> Result<String, Google2FaError> {
        self.engine.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)
    }

    /// Generates a cryptographically random Base32 secret key with a Base32-encoded prefix.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::generate_secret_key_with_prefix`].
    pub fn generate_secret_key_with_prefix(
        &self,
        length: usize,
        prefix: &[u8],
    ) -> Result<String, Google2FaError> {
        self.engine.generate_secret_key_with_prefix(length, prefix)
    }

    /// Returns the current TOTP code for `secret`.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::get_current_otp`].
    pub fn get_current_otp(&self, secret: &str) -> Result<String, Google2FaError> {
        self.engine.get_current_otp(secret)
    }

    /// Builds the `otpauth://totp/...` provisioning URI for QR code rendering.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::get_qr_code_url`].
    pub fn get_qr_code_url(
        &self,
        company: &str,
        holder: &str,
        secret: &str,
    ) -> Result<String, Google2FaError> {
        self.engine.get_qr_code_url(company, holder, secret)
    }

    /// Verifies `code` against `secret` at the current system time.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::verify_key`].
    pub fn verify_key(&self, secret: &str, code: &str) -> Result<bool, Google2FaError> {
        self.engine.verify_key(secret, code)
    }

    /// Verifies `code` against `secret` at `unix_secs`.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::verify_key_at`].
    pub fn verify_key_at(&self, secret: &str, code: &str, unix_secs: u64) -> Result<bool, Google2FaError> {
        self.engine.verify_key_at(secret, code, unix_secs)
    }

    /// Verifies `code` against `secret` at the current system time with replay protection.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::verify_key_newer`].
    pub fn verify_key_newer(
        &self,
        secret: &str,
        code: &str,
        old_timestamp: Option<u64>,
        window: Option<u64>,
    ) -> Result<Option<u64>, Google2FaError> {
        self.engine.verify_key_newer(secret, code, old_timestamp, window)
    }

    /// Verifies `code` against `secret` at `unix_secs` with replay protection.
    ///
    /// # Errors
    ///
    /// Propagates [`Google2FaError`] from [`Google2Fa::verify_key_newer_at`].
    pub fn verify_key_newer_at(
        &self,
        secret: &str,
        code: &str,
        old_timestamp: Option<u64>,
        window: Option<u64>,
        unix_secs: u64,
    ) -> Result<Option<u64>, Google2FaError> {
        self.engine
            .verify_key_newer_at(secret, code, old_timestamp, window, unix_secs)
    }
}

/// Seeds [`Google2FaConfig`] from the environment and binds [`Google2FaService`] as a singleton.
///
/// Mirrors `PragmaRX\Google2FALaravel\ServiceProvider`.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_google2fa::Google2FaServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(Google2FaServiceProvider);
/// });
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct Google2FaServiceProvider;

impl ServiceProvider for Google2FaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        if config.get::<Google2FaConfig>().is_none() {
            config.set(Google2FaConfig::from_env(env));
        }
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app| async move {
            let config = app.config().get::<Google2FaConfig>().cloned().unwrap_or_default();
            Ok(Google2FaService::new(config))
        });
    }
}

/// Context passed to a custom OTP challenge responder in [`Google2FaMiddleware`] or
/// [`Google2FaStatelessMiddleware`].
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ChallengeContext {
    /// Computed HTTP status code (`200`, `400`, or `422`).
    pub status: StatusCode,
    /// OTP check outcome (`Empty` or `Invalid`).
    pub otp_status: OtpStatus,
    /// Configured error message for `status`.
    pub message: String,
    /// Whether the incoming request prefers a JSON response.
    pub wants_json: bool,
}

type ChallengeResponder = Arc<dyn Fn(ChallengeContext) -> Response + Send + Sync>;

/// Session-backed Laravel middleware enforcing two-factor authentication on protected routes.
///
/// Mirrors `PragmaRX\Google2FALaravel\Middleware`.
pub struct Google2FaMiddleware<U> {
    on_challenge: Option<ChallengeResponder>,
    user: PhantomData<fn() -> U>,
}

impl<U> Default for Google2FaMiddleware<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Google2FaMiddleware<U> {
    /// Creates the stateful 2FA middleware with the default JSON/HTML challenge responder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            on_challenge: None,
            user: PhantomData,
        }
    }

    /// Registers a custom challenge responder (for example, rendering an `oxblade` or MiniJinja
    /// 2FA prompt view or redirecting to a challenge route).
    #[must_use]
    pub fn on_challenge(
        mut self,
        responder: impl Fn(ChallengeContext) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.on_challenge = Some(Arc::new(responder));
        self
    }
}

impl<U> Middleware for Google2FaMiddleware<U>
where
    U: Authenticatable + HasTwoFactorSecret,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        handle_middleware::<U>(request, next, false, self.on_challenge.as_ref()).await
    }
}

/// Stateless Laravel middleware enforcing an OTP on every request without session storage.
///
/// Mirrors `PragmaRX\Google2FALaravel\MiddlewareStateless`.
pub struct Google2FaStatelessMiddleware<U> {
    on_challenge: Option<ChallengeResponder>,
    user: PhantomData<fn() -> U>,
}

impl<U> Default for Google2FaStatelessMiddleware<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Google2FaStatelessMiddleware<U> {
    /// Creates the stateless 2FA middleware with the default JSON/HTML challenge responder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            on_challenge: None,
            user: PhantomData,
        }
    }

    /// Registers a custom challenge responder.
    #[must_use]
    pub fn on_challenge(
        mut self,
        responder: impl Fn(ChallengeContext) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.on_challenge = Some(Arc::new(responder));
        self
    }
}

impl<U> Middleware for Google2FaStatelessMiddleware<U>
where
    U: Authenticatable + HasTwoFactorSecret,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        handle_middleware::<U>(request, next, true, self.on_challenge.as_ref()).await
    }
}

async fn handle_middleware<U>(
    mut request: Request,
    next: Next,
    stateless: bool,
    on_challenge: Option<&ChallengeResponder>,
) -> laravel::Result<Response>
where
    U: Authenticatable + HasTwoFactorSecret,
{
    let service = resolve_service().await;

    let Some(user) = request.user::<U>().await? else {
        if !stateless && let Ok(session) = request.session() {
            let session = session.clone();
            let mut store = LaravelSessionStore::new(&session);
            let mut auth = Authenticator::boot(&service, &mut store);
            auth.logout();
        }
        return Ok(next.run(request).await);
    };

    let Some(secret) = user.google2fa_secret().filter(|s| !s.is_empty()) else {
        if !stateless && let Ok(session) = request.session() {
            let session = session.clone();
            let mut store = LaravelSessionStore::new(&session);
            let mut auth = Authenticator::boot(&service, &mut store);
            auth.logout();
        }
        return Ok(next.run(request).await);
    };

    if !service.config().enabled() {
        return Ok(next.run(request).await);
    }

    let subject = user_subject(&user)?;

    // Validate the user's current stored secret and compute its user+credential binding BEFORE
    // trusting any cached 2FA session approval.
    let binding = match service.google2fa().base32_decode(secret) {
        Ok(raw) => compute_auth_binding(&subject, &raw),
        Err(err) => {
            if !stateless && let Ok(session) = request.session() {
                let session = session.clone();
                let mut store = LaravelSessionStore::new(&session);
                let mut auth = Authenticator::boot(&service, &mut store);
                auth.logout();
            }
            return Err(laravel::Error::from(err));
        }
    };

    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| laravel::Error::msg("system clock is earlier than the Unix epoch"))?
        .as_secs();

    if !stateless {
        let session = request.session()?.clone();
        let mut store = LaravelSessionStore::new(&session);
        let mut auth = Authenticator::boot(&service, &mut store);
        if auth.two_factor_auth_still_valid_for(&binding, now_unix_secs) {
            return Ok(next.run(request).await);
        }
    }

    request.load_input().await?;
    let otp_input = extract_otp_from_body(&request, service.config().otp_input());

    let otp_status = if stateless {
        let mut store = NoopSessionStore;
        let mut auth = Authenticator::boot_stateless(&service, &mut store);
        auth.check_otp(
            &subject,
            secret,
            otp_input.as_deref().map(String::as_str),
            now_unix_secs,
        )
        .map_err(laravel::Error::from)?
    } else {
        let session = request.session()?.clone();
        let mut store = LaravelSessionStore::new(&session);
        let mut auth = Authenticator::boot(&service, &mut store);
        auth.check_otp(
            &subject,
            secret,
            otp_input.as_deref().map(String::as_str),
            now_unix_secs,
        )
        .map_err(laravel::Error::from)?
    };

    if otp_status == OtpStatus::Valid {
        return Ok(next.run(request).await);
    }

    let status =
        Authenticator::<NoopSessionStore>::make_challenge_status(request.method() == Method::GET, otp_status);
    let message = service.config().error_messages().for_status(status).to_owned();
    let wants_json = request.wants_json();

    let ctx = ChallengeContext {
        status,
        otp_status,
        message,
        wants_json,
    };

    if let Some(responder) = on_challenge {
        return Ok(responder(ctx));
    }

    Ok(default_challenge_response(ctx))
}

async fn resolve_service() -> Arc<Google2FaService> {
    if let Ok(injected) = laravel::resolve::<Google2FaService>().await {
        return injected.into();
    }
    let config = laravel::config()
        .get::<Google2FaConfig>()
        .cloned()
        .unwrap_or_default();
    Arc::new(Google2FaService::new(config))
}

/// Extracts the configured OTP field from a JSON object or form-urlencoded request body into
/// zeroizing storage.
fn extract_otp_from_body(request: &Request, field: &str) -> Option<Zeroizing<String>> {
    let bytes = request.content()?;
    if bytes.is_empty() {
        return None;
    }

    let content_type = request
        .header(header::CONTENT_TYPE)
        .unwrap_or_default()
        .to_ascii_lowercase();

    if content_type.starts_with("application/json") || content_type.contains("+json") {
        let mut value: Value = serde_json::from_slice(bytes).ok()?;
        let entry = value.get_mut(field)?;
        return match entry {
            Value::String(s) => Some(Zeroizing::new(std::mem::take(s))),
            Value::Number(n) => Some(Zeroizing::new(n.to_string())),
            _ => None,
        };
    }

    if content_type.starts_with("application/x-www-form-urlencoded") || content_type.is_empty() {
        let mut pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(bytes).ok()?;
        let mut matched: Option<Zeroizing<String>> = None;
        for (k, mut v) in pairs.drain(..) {
            if k == field {
                matched = Some(Zeroizing::new(v));
            } else {
                v.zeroize();
            }
        }
        return matched;
    }

    None
}

fn default_challenge_response(ctx: ChallengeContext) -> Response {
    if ctx.wants_json {
        Response::new(Json(json!({ "message": ctx.message })))
            .with_status(ctx.status)
            .with_header(header::CACHE_CONTROL, "no-store")
    } else {
        let body = if ctx.status == StatusCode::OK {
            "One-time password required.".to_owned()
        } else {
            ctx.message
        };
        Response::new(body)
            .with_status(ctx.status)
            .with_header(header::CACHE_CONTROL, "no-store")
    }
}
