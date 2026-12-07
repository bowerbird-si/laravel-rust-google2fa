# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- `laravel-rust-google2fa-core`: framework-free RFC 6238 TOTP and RFC 4226 HOTP engine matching
  `pragmarx/google2fa` (`v9.1.0`), supporting SHA-1, SHA-256, and SHA-512, OS CSPRNG Base32
  secret generation, strict canonical Base32 decoding, constant-time full-window OTP verification,
  `verify_key_newer` replay protection, `Zeroizing` secret buffers, redacted `Debug` output, and
  RFC 3986 `otpauth://` provisioning URI generation.
- `laravel-rust-google2fa`: Laravel for Rust `0.2` adapter matching `pragmarx/google2fa-laravel`
  (`v3.0.1`), including `Google2FaConfig` (with `OTP_*` environment loading), `Google2FaService`,
  `Google2FaServiceProvider`, session-backed and stateless `Authenticator`, `OtpStatus`,
  `HasTwoFactorSecret`, `Google2FaMiddleware`, and `Google2FaStatelessMiddleware`.
- PHP 8.4 conformance suite with 92 fixtures generated from `pragmarx/google2fa` `v9.1.0`.
- User documentation (`docs/`), design specification (`design/SPEC.md`), ADR 0001, and runnable
  `quickstart` example.
