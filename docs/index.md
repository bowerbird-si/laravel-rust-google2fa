# laravel-rust-google2fa

Rust port of `pragmarx/google2fa` v9.1.0 and `pragmarx/google2fa-laravel` v3.0.1: RFC 6238 TOTP and RFC 4226 HOTP for Laravel for Rust.

`laravel-rust-google2fa-core` provides constant-time TOTP/HOTP generation, verification, canonical Base32 handling, and `otpauth://` URIs with zero framework dependencies. `laravel-rust-google2fa` adds `Google2FaServiceProvider`, `Google2FaConfig`, `Authenticator`, and stateful/stateless middleware for Laravel for Rust `0.3`, verified against 96 PHP fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the crate, configure `OTP_*` settings, and verify your first TOTP code | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow tested patterns for QR enrollment, atomic replay prevention, middleware, and remember-me | [Cookbook](cookbook.md) |
| Review constant-time guarantees, memory zeroization, session binding, and app obligations | [Security](security.md) |
| Diagnose `Google2FaError`, body-only OTP submission, Base32 rules, and clock drift | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `pragmarx/google2fa` and `pragmarx/google2fa-laravel` calls, configs, and middleware to Rust | [Migrating from PHP](migrating-from-php.md) |

## Crates and design documents

- `laravel-rust-google2fa` provides `Google2FaConfig`, `Google2FaService`, `Google2FaServiceProvider`, `HasTwoFactorSecret`, `Authenticator`, `Google2FaMiddleware`, and `Google2FaStatelessMiddleware`, and re-exports every core item.
- `laravel-rust-google2fa-core` provides `Google2Fa`, `Algorithm`, `Google2FaError`, Base32 helpers, and `otpauth://` URI construction with `#![forbid(unsafe_code)]`.
- Pair `get_qr_code_url` with [`laravel-rust-qrcode`](https://oss.bowerbird.si/qrcode/) when rendering QR SVGs or PNGs.
- Detailed specification, threat analysis, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
