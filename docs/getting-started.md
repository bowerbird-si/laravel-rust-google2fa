# Getting started

Install `laravel-rust-google2fa`, generate a Base32 TOTP secret, build an `otpauth://` URI, configure `OTP_*` settings, and protect Laravel routes.

## Choose a crate

| Crate | Framework dependency | Use when |
| --- | --- | --- |
| `laravel-rust-google2fa` | `laravel-rust` 0.3 | Adding 2FA services, session state, and route middleware to a Laravel for Rust app. |
| `laravel-rust-google2fa-core` | none | Using constant-time TOTP/HOTP, canonical Base32, and `otpauth://` URIs in any Rust project. |

Both crates enforce `#![forbid(unsafe_code)]` and match `pragmarx/google2fa` v9.1.0 across 96 PHP fixtures.

## Installation

Add the Laravel adapter from crates.io:

```sh
cargo add laravel-rust-google2fa
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-google2fa = "0.2"
```

If you only need framework-free TOTP/HOTP primitives without `laravel-rust`:

```toml
[dependencies]
laravel-rust-google2fa-core = "0.2"
```

## Quick example

Generate a 32-character (160-bit) Base32 secret, create an `otpauth://` provisioning URI for an authenticator app, and verify a code with replay protection (runnable via `cargo run --example quickstart`):

```rust
use laravel_rust_google2fa::{DEFAULT_SECRET_KEY_LENGTH, Google2Fa, Google2FaError};

fn main() -> Result<(), Google2FaError> {
    let g2fa = Google2Fa::new();

    let secret = g2fa.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)?;
    let qr_url = g2fa.get_qr_code_url("Acme Corp", "account-1", &secret)?;
    assert!(qr_url.starts_with("otpauth://totp/Acme%20Corp:account-1?secret="));
    println!("Provisioning URI built ({} bytes).", qr_url.len());

    let unix_secs = 1_700_000_000;
    let code = g2fa.oath_totp_at(&secret, unix_secs)?;
    let matched_step = g2fa.verify_key_newer_at(&secret, &code, None, Some(0), unix_secs)?;
    println!("Verified at time-step: {matched_step:?}");

    // Replaying the same code at the same time-step is rejected.
    let replay = g2fa.verify_key_newer_at(&secret, &code, matched_step, Some(0), unix_secs)?;
    assert_eq!(replay, None);
    Ok(())
}
```

## Environment variables and configuration

`Google2FaServiceProvider` seeds `Google2FaConfig` from four environment variables matching `pragmarx/google2fa-laravel` (`config/google2fa.php`), and binds `Google2FaService` as a singleton:

| Variable | Builder method | Default | Purpose |
| --- | --- | --- | --- |
| `OTP_ENABLED` | `with_enabled(bool)` | `true` | Enable or disable middleware enforcement. |
| `OTP_LIFETIME` | `with_lifetime(u64)` | `0` | 2FA session lifetime in minutes (`0` = valid for the Laravel session). |
| `OTP_KEEP_ALIVE` | `with_keep_alive(bool)` | `true` | Refresh `auth_time` on every authenticated request. |
| `OTP_THROW_EXCEPTION` | `with_throw_exceptions(bool)` | `true` | Return `AuthenticatorError::EmptyOneTimePassword` from `require_one_time_password` when empty. |

Additional builder options on `Google2FaConfig`: `with_session_var` (default `"google2fa"`), `with_otp_input` (default `"one_time_password"`), `with_window` (`0..=60`, default `1`), `with_forbid_old_passwords` (default `false`), `with_error_messages`, `with_algorithm` (default `Algorithm::Sha1`), `with_one_time_password_length` (`1..=10`, default `6`), `with_key_regeneration` (default `30` s), `with_enforce_google_authenticator_compatibility` (default `true`), and `with_strip_code_whitespace` (default `false`).

## Laravel for Rust setup

Register `Google2FaServiceProvider`, implement `HasTwoFactorSecret` on your `Authenticatable` user model, and attach middleware to protected routes:

```rust
use laravel::Application;
use laravel::http::Response;
use laravel::routing::Router;
use laravel_rust_google2fa::{
    Google2FaConfig, Google2FaMiddleware, Google2FaServiceProvider,
    Google2FaStatelessMiddleware, HasTwoFactorSecret,
};

struct User {
    id: u64,
    totp_secret: Option<String>,
}

impl HasTwoFactorSecret for User {
    fn google2fa_secret(&self) -> Option<&str> {
        self.totp_secret.as_deref()
    }
}

let _builder = Application::configure()
    .with_providers(|providers| {
        providers.add(Google2FaServiceProvider);
    })
    .with_config(|config, _| {
        config.set(
            Google2FaConfig::new()
                .with_lifetime(30)
                .with_forbid_old_passwords(true),
        );
    })
    .with_routing(|routing, _| {
        routing.web(|route: &mut Router| {
            route
                .get("/dashboard", || async { "ok" })
                .middleware(Google2FaMiddleware::<User>::new().on_challenge(|ctx| {
                    Response::new(ctx.message).with_status(ctx.status)
                }));
            route
                .post("/api/action", || async { "ok" })
                .middleware(Google2FaStatelessMiddleware::<User>::new());
        });
    });
```

Both middlewares read `one_time_password` from JSON (`application/json`) or form (`application/x-www-form-urlencoded`) request bodies only—never from URL query strings.

## Error handling

All fallible core calls return `Result<T, Google2FaError>`:

- `Google2FaError::SecretKeyTooShort` / `SecretKeyTooLong`: secret outside `16..=1024` Base32 characters.
- `Google2FaError::InvalidCharacters`: non-RFC-4648 characters (including `=`, `0`, `1`, `8`, `9`, or spaces).
- `Google2FaError::IncompatibleWithGoogleAuthenticator`: secret length is not a power of two while Google Authenticator compatibility is enforced.
- `Google2FaError::InvalidBase32Length` / `NonCanonicalBase32`: invalid unpadded Base32 length or non-zero trailing pad bits.
- `Google2FaError::WindowTooLarge` / `InvalidOtpLength` / `InvalidPeriod`: out-of-bounds verification window (`> 60`), digit length (outside `1..=10`), or zero period.
- `Google2FaError::InvalidQrParameter`: ASCII control characters in `company` or `holder`.

## Next steps

- Follow end-to-end recipes for QR enrollment, atomic replay blocking, middleware challenges, and remember-me in the [Cookbook](cookbook.md).
- Review constant-time verification, zeroization, and deployment rules in [Security](security.md).
- Diagnose `Google2FaError` variants and middleware behavior in [Troubleshooting](troubleshooting.md).
- Map PHP `pragmarx/google2fa` calls and differences in [Migrating from PHP](migrating-from-php.md).
