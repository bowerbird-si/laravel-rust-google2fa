# Getting started

Add `laravel-rust-google2fa` to a Rust or Laravel for Rust project, generate a Base32 TOTP secret, build an `otpauth://` URI, and protect routes with two-factor middleware.

## Prerequisites

- Rust toolchain matching the workspace `rust-version`
- Optional: Laravel for Rust `0.2` (use `laravel-rust-google2fa-core` directly if you do not use the framework)

## Installation

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
laravel-rust-google2fa = "0.1"
```

If you only need framework-free TOTP/HOTP primitives without `laravel-rust`:

```toml
[dependencies]
laravel-rust-google2fa-core = "0.1"
```

## Quick example

Generate a 32-character (160-bit) Base32 secret, create an `otpauth://` provisioning URI for an authenticator app, and verify a code with replay protection:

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

    let replay = g2fa.verify_key_newer_at(&secret, &code, matched_step, Some(0), unix_secs)?;
    assert_eq!(replay, None);
    Ok(())
}
```

## Laravel for Rust setup

Register `Google2FaServiceProvider` on your `Application` builder to seed `Google2FaConfig` from the environment (`OTP_ENABLED`, `OTP_LIFETIME`, `OTP_KEEP_ALIVE`, `OTP_THROW_EXCEPTION`) and bind `Google2FaService` as a singleton:

```rust
use laravel::Application;
use laravel_rust_google2fa::{Google2FaConfig, Google2FaServiceProvider};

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
    });
```

Implement `HasTwoFactorSecret` on your `Authenticatable` user model, then attach `Google2FaMiddleware::<User>::new()` to session-backed web routes or `Google2FaStatelessMiddleware::<User>::new()` to stateless API routes.

## Error handling

All fallible core calls return `Result<T, Google2FaError>`. Match on variants to distinguish invalid input from verification failures:

- `Google2FaError::SecretKeyTooShort` / `SecretKeyTooLong`: secret outside `16..=1024` Base32 characters.
- `Google2FaError::InvalidCharacters`: non-RFC-4648 characters (including `=`, `0`, `1`, `8`, `9`, or spaces).
- `Google2FaError::IncompatibleWithGoogleAuthenticator`: secret length is not a power of two while Google Authenticator compatibility is enforced.
- `Google2FaError::InvalidBase32Length` / `NonCanonicalBase32`: invalid unpadded Base32 length or non-zero trailing pad bits.
- `Google2FaError::WindowTooLarge`: verification window exceeds `MAX_WINDOW` (`60`).
- `Google2FaError::InvalidQrParameter`: ASCII control characters in `company` or `holder`.

## Next

- [Migrating from PHP](migrating-from-php.md) for side-by-side PHP-to-Rust equivalents and intentional differences.
- [Security](security.md) for replay protection, secret redaction, and application responsibilities.
