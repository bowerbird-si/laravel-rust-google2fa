# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.4
Update both dependencies if you use the Laravel adapter.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-google2fa = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-google2fa = "0.5"
```

If you use only `laravel-rust-google2fa-core`, update it to `"0.5"`. The core crate remains independent of Laravel.

## [0.4.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.3

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-google2fa = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-google2fa = "0.4"
```

If you use only `laravel-rust-google2fa-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-google2fa = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-google2fa = "0.3"
```

If you use only `laravel-rust-google2fa-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.1] - 2026-12-13

### Changed

- Tighten migration guide and troubleshooting notes to describe only this package's validation and middleware input rules.
- Upgrade the package kit to v0.3.21.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2).
- Use the framework’s `Env::from_iter` for isolated configuration tests and the
  `Google2FaConfig::from_env` example. The adapter’s runtime behavior is unchanged.

### Migration from 0.1

Update both dependencies in your application's `Cargo.toml`.

Before

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-google2fa = "0.1"
```

After

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-google2fa = "0.2"
```

If your tests built an `Env` with `Env::set`, construct it from key-value pairs with
`Env::from_iter` instead.

If you use the framework-free `laravel-rust-google2fa-core` directly, change its version to
`"0.2"`. It still does not require the framework.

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
- PHP 8.4 conformance suite with 96 fixtures generated from `pragmarx/google2fa` `v9.1.0`.
- Constant-time Base32 decoding and encoding, fixed-work expected-code rendering, zeroized HMAC
  state, digests and expected codes, and a constant-time `PartialEq` for `Google2Fa`.
- Fail-closed adapter behaviour: cached 2FA session approvals are bound to the authenticated user ID
  (`user_subject(&user)`) and active secret digest (`google2fa.auth_binding`), stale approvals are
  cleared on account switch, secret rotation/removal, guest transitions, disabled intervals, or
  malformed secrets, a 2FA session without `auth_time` expires when `lifetime` is set (and across
  clock rollbacks exceeding `lifetime`), replay protection requires atomic counter advancement,
  the middlewares read the code from the request body only, and `OTP_*` variables are parsed with
  `Env::get` so invalid values are reported by `Env::validate`.
- Threat model (`design/threat-model.md`) and `libFuzzer` targets for Base32 decoding, OTP
  verification and `otpauth://` URI generation (`fuzz/`).
- User documentation (`docs/`), design specification (`design/SPEC.md`), ADR 0001, and runnable
  `quickstart` example.
