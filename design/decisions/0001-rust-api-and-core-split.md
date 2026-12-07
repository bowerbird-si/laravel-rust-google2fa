# ADR 0001: Rust API design and two-crate workspace split

- **Date:** 2026-12-07
- **Status:** Accepted
- **Issue:** GIN-4312

## Context

`pragmarx/google2fa` (`v9.1.0`) is a standalone RFC 6238 TOTP / RFC 4226 HOTP library, and `pragmarx/google2fa-laravel` (`v3.0.1`) layers Laravel configuration, session tracking, and route middleware on top of it. Downstream Rust applications (such as BookStack ports and Laravel for Rust apps) need both pure TOTP primitives without framework dependencies and a drop-in Laravel for Rust `0.2` adapter.

## Decision

1. **Two-crate workspace split:**
   - `crates/core` (`laravel-rust-google2fa-core`): zero framework dependencies, pure Rust (`#![forbid(unsafe_code)]`), using `hmac`, `sha1`, `sha2`, `subtle`, `getrandom`, `zeroize`, and `thiserror` aligned with `laravel-rust` `0.2` dependency versions so downstream builds avoid duplicate crate versions.
   - `crates/laravel-rust-google2fa` (`laravel-rust-google2fa`): re-exports `laravel-rust-google2fa-core` and adds `Google2FaConfig`, `Google2FaService`, `Google2FaServiceProvider`, `OtpStatus`, `TwoFactorSession`, `Authenticator`, `HasTwoFactorSecret`, `Google2FaMiddleware`, and `Google2FaStatelessMiddleware`.
2. **Typed, explicit time and replay APIs:**
   - Provide both wall-clock methods (`get_current_otp`, `verify_key`, `verify_key_newer`) and deterministic timestamp/counter methods (`oath_totp`, `oath_totp_at`, `verify_key_at`, `verify_key_with_window`, `verify_key_newer_at`, `verify_at_counter`) so callers and conformance tests never depend on global clock mutation.
   - Return `Result<Option<u64>, Google2FaError>` from `verify_key_newer*` instead of PHP's `bool|int`.
3. **Security-by-default invariants:**
   - Redact stored secrets in `Debug` (`[REDACTED]`) and zero decoded secret buffers on drop via `zeroize::Zeroizing`.
   - Use `subtle::ConstantTimeEq` and iterate the full verification window without early exit.
   - Enforce bounded `MAX_WINDOW` (`60`) and `MAX_SECRET_KEY_LENGTH` (`1024`), strict Base32 canonicality, and `otpauth://` input validation.
4. **Delegate QR image rendering:**
   - Keep `get_qr_code_url` in core and leave SVG/PNG rendering to `laravel-rust-qrcode` rather than pulling graphics libraries into an authentication crate.

## Consequences

- Pure Rust callers can depend on `laravel-rust-google2fa-core` without pulling in `laravel-rust`, Axum, or Tokio.
- Laravel for Rust applications get single-crate onboarding via `laravel-rust-google2fa` with full session-backed and stateless 2FA middleware.
- Both crates share `LICENSE`, `NOTICE`, and `README.md` via symlinks and satisfy `cargo-deny` cleanly.
