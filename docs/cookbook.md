# Cookbook

Practical recipes for TOTP enrollment with QR codes, database-backed replay protection, custom 2FA middleware challenges, stateless APIs, and tests.

## 1. Enroll a user and build a QR provisioning URI

**Goal:** Generate a fresh 160-bit Base32 secret, produce an `otpauth://` URI to hand to [`laravel-rust-qrcode`](https://oss.bowerbird.si/qrcode/) for SVG/PNG rendering, and require the user to verify one live code before enabling 2FA on their account.

```rust
use laravel_rust_google2fa::{DEFAULT_SECRET_KEY_LENGTH, Google2FaError, Google2FaService};

fn start_enrollment(
    service: &Google2FaService,
    account_label: &str,
) -> Result<(String, String), Google2FaError> {
    // 32 Base32 chars = 160 bits of OS CSPRNG entropy.
    let pending_secret = service.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)?;
    let otpauth_uri = service.get_qr_code_url("Acme Corp", account_label, &pending_secret)?;

    // Pass `otpauth_uri` to `laravel-rust-qrcode` to render an inline SVG.
    // Never log `pending_secret` or `otpauth_uri`.
    Ok((pending_secret, otpauth_uri))
}

fn confirm_enrollment(
    service: &Google2FaService,
    pending_secret: &str,
    submitted_code: &str,
) -> Result<Option<u64>, Google2FaError> {
    // Verify the user's first code and return the matched time-step counter to persist alongside
    // the encrypted secret so the enrollment code itself cannot be replayed on first login.
    service.verify_key_newer(pending_secret, submitted_code, None, None)
}
```

**Pitfalls:**
- Do not overwrite an active 2FA secret until `confirm_enrollment` returns `Ok(Some(counter))`; otherwise an abandoned enrollment screen locks the user out.
- Encrypt the stored Base32 secret at rest before persisting it to your database.

## 2. Database-backed atomic replay prevention across concurrent requests

**Goal:** Guarantee every TOTP code is accepted at most once across all browser sessions and concurrent HTTP workers by persisting the matched counter returned by `verify_key_newer`.

```rust
use laravel_rust_google2fa::{Google2FaError, Google2FaService};

/// Verifies `code` strictly newer than `last_used_counter` and commits the new counter atomically.
fn verify_once_in_db(
    service: &Google2FaService,
    secret: &str,
    code: &str,
    last_used_counter: Option<u64>,
    atomic_advance: impl FnOnce(u64) -> bool,
) -> Result<bool, Google2FaError> {
    let Some(matched_counter) = service.verify_key_newer(secret, code, last_used_counter, None)? else {
        return Ok(false);
    };

    // Execute an atomic conditional UPDATE in SQL, for example:
    // UPDATE users SET totp_last_counter = $1
    // WHERE id = $2 AND (totp_last_counter IS NULL OR totp_last_counter < $1)
    // Return `true` only if rows_affected == 1.
    Ok(atomic_advance(matched_counter))
}
```

**Why this matters:**
- Session-level `forbid_old_passwords` blocks replays within a single serialized session store, but standard HTTP session drivers load and save snapshots per request. An atomic conditional database `UPDATE` on `totp_last_counter` stops parallel requests and separate sessions from redeeming the same 30-second code twice.

## 3. Custom `.on_challenge(...)` responder for web and JSON routes

**Goal:** Render an HTML challenge page for browser `GET` requests while returning structured JSON error payloads (`400` empty, `422` invalid) with `Cache-Control: no-store` for API/XHR clients.

```rust
use laravel::http::{Json, Response, header};
use laravel::routing::Router;
use laravel_rust_google2fa::{ChallengeContext, Google2FaMiddleware};
use serde_json::json;

fn mount_protected_routes<U>(route: &mut Router)
where
    U: laravel::auth::Authenticatable + laravel_rust_google2fa::HasTwoFactorSecret,
{
    let guard = Google2FaMiddleware::<U>::new().on_challenge(|ctx: ChallengeContext| {
        if ctx.wants_json {
            return Response::new(Json(json!({
                "status": format!("{:?}", ctx.otp_status),
                "message": ctx.message,
            })))
            .with_status(ctx.status)
            .with_header(header::CACHE_CONTROL, "no-store");
        }

        // Render your 2FA form template (for example via `oxblade`) with `ctx.message`.
        let html = format!(
            "<form method=\"post\"><p>{}</p><input name=\"one_time_password\" inputmode=\"numeric\" autocomplete=\"one-time-code\"></form>",
            ctx.message
        );
        Response::new(html)
            .with_status(ctx.status)
            .with_header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .with_header(header::CACHE_CONTROL, "no-store")
    });

    route
        .get("/settings/security", || async { "security settings" })
        .middleware(guard);
}
```

**Status codes passed in `ChallengeContext`:**
- `GET` request missing an OTP -> `200 OK` (`OtpStatus::Empty`) so browser challenge forms render normally.
- Non-`GET` request missing/empty OTP -> `400 Bad Request` (`OtpStatus::Empty`, `cannot_be_empty` message).
- Any request with a wrong OTP -> `422 Unprocessable Entity` (`OtpStatus::Invalid`, `wrong_otp` message).

## 4. Stateless per-request OTP protection for high-risk API endpoints

**Goal:** Require a fresh TOTP code in the JSON or form POST body on every sensitive call (such as wire transfers or API token deletion), even if the user already passed session 2FA earlier.

```rust
use laravel::routing::Router;
use laravel_rust_google2fa::Google2FaStatelessMiddleware;

fn mount_stateless_routes<U>(route: &mut Router)
where
    U: laravel::auth::Authenticatable + laravel_rust_google2fa::HasTwoFactorSecret,
{
    route
        .post("/api/keys/revoke-all", || async { "revoked" })
        .middleware(Google2FaStatelessMiddleware::<U>::new());
}
```

Callers submit the code in the request body—never in the query string:

```sh
curl -X POST https://app.example.com/api/keys/revoke-all \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -d '{"one_time_password":"123456"}'
```

## 5. Remember-me login binding with `login_via_remember_user`

**Goal:** When an application restores a user session via a remember-me cookie and wants to avoid re-prompting for 2FA, bind the session approval to the authenticated user's exact `user_subject(&user)` and active TOTP secret.

```rust
use laravel::auth::Authenticatable;
use laravel_rust_google2fa::{
    Authenticator, Google2FaError, Google2FaService, HasTwoFactorSecret, TwoFactorSession,
};

fn mark_remembered_session<U, S>(
    service: &Google2FaService,
    session: &mut S,
    user: &U,
    via_remember: bool,
    now_unix_secs: u64,
) -> Result<bool, Google2FaError>
where
    U: Authenticatable + HasTwoFactorSecret,
    S: TwoFactorSession,
{
    let mut auth = Authenticator::boot(service, session);
    auth.login_via_remember_user(via_remember, user, now_unix_secs)
}
```

**How it works:**
- `login_via_remember_user` computes the same SHA-256 `google2fa.auth_binding` from `user_subject(user)` and the decoded secret that `Google2FaMiddleware` checks, so switching accounts or rotating the secret invalidates the cached approval automatically.

## 6. Deterministic tests with `*_at` timestamps and `MemorySessionStore`

**Goal:** Write fast, flake-free unit tests for TOTP verification, session lifetime expiration, `keep_alive`, and replay blocking without sleeping or depending on wall-clock time.

```rust
use laravel_rust_google2fa::{
    Authenticator, AuthenticatorError, Google2FaConfig, Google2FaService, MemorySessionStore,
    OtpStatus,
};

fn verify_session_lifecycle() -> Result<(), AuthenticatorError> {
    let secret = "ADUMJO5634NPDEKW";
    let now = 786_402_000;

    let config = Google2FaConfig::new()
        .with_lifetime(1)
        .with_keep_alive(true)
        .with_forbid_old_passwords(true);
    let service = Google2FaService::new(config);
    let mut session = MemorySessionStore::new();
    let mut auth = Authenticator::boot(&service, &mut session);

    let code = service.google2fa().oath_totp_at(secret, now)?;
    assert_eq!(auth.check_otp("user-1", secret, Some(&code), now)?, OtpStatus::Valid);
    assert!(auth.is_authenticated("user-1", Some(secret), None, now + 30)?);

    // Replaying the same step is rejected while `forbid_old_passwords` is enabled.
    assert_eq!(auth.verify_google2fa(secret, &code, now)?, None);

    // Advancing past the 1-minute lifetime expires and logs out the 2FA session.
    assert!(!auth.is_authenticated("user-1", Some(secret), None, now + 30 + 180)?);
    Ok(())
}
```
