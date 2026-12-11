# Specification: `laravel-rust-google2fa`

This document specifies the Rust port of [`pragmarx/google2fa`](https://github.com/antonioribeiro/google2fa) (`v9.1.0`, commit `f00bc788c555adfb6765c437ff3538e59cd88af1`) and [`pragmarx/google2fa-laravel`](https://github.com/antonioribeiro/google2fa-laravel) (`v3.0.1`, commit `d885bb5bca8be03b226d040aa80250402760a67c`).

## 1. Standards and Upstream References

- **RFC 4226** — HOTP: An HMAC-Based One-Time Password Algorithm
- **RFC 6238** — TOTP: Time-Based One-Time Password Algorithm
- **RFC 4648** — The Base16, Base32, and Base64 Data Encodings (Section 6, Base32)
- **RFC 3986** — Uniform Resource Identifier (URI): Generic Syntax (percent-encoding for `otpauth://` URIs)
- **Google Authenticator Key URI Format** — `otpauth://totp/{issuer}:{account}?secret=...&issuer=...&algorithm=...&digits=...&period=...`
- **Consumer reference** — BookStack (`TotpService.php`), which uses SHA-1, default secret generation, `getQRCodeUrl`, and `verifyKey`.

## 2. Core Crate (`laravel-rust-google2fa-core`)

The core crate is framework-free pure Rust (`#![forbid(unsafe_code)]`) implementing RFC 4226 HOTP, RFC 6238 TOTP, Base32 secret generation/encoding/decoding, constant-time OTP verification with replay protection, and `otpauth://` URI generation.

### 2.1 Hash Algorithms (`Algorithm`)

`#[non_exhaustive]` enum:

| Variant | PHP constant | `otpauth://` query value |
| --- | --- | --- |
| `Algorithm::Sha1` (default) | `Constants::SHA1` (`"sha1"`) | `SHA1` |
| `Algorithm::Sha256` | `Constants::SHA256` (`"sha256"`) | `SHA256` |
| `Algorithm::Sha512` | `Constants::SHA512` (`"sha512"`) | `SHA512` |

`Algorithm::from_str` / `TryFrom<&str>` accepts `"sha1"`, `"sha256"`, `"sha512"` (case-sensitive, like PHP's `setAlgorithm()`) and returns `Google2FaError::InvalidAlgorithm` for anything else.

### 2.2 Configuration & Defaults (`Google2Fa`)

| Parameter | Default | Validation / Bounds | PHP equivalent |
| --- | --- | --- | --- |
| `algorithm` | `Algorithm::Sha1` | `Sha1 \| Sha256 \| Sha512` | `getAlgorithm` / `setAlgorithm` |
| `one_time_password_length` | `6` | `1..=10` (`InvalidOtpLength`) | `getOneTimePasswordLength` / `setOneTimePasswordLength` |
| `key_regeneration` (period) | `30` seconds | `>= 1` (`InvalidPeriod`) | `getKeyRegeneration` / `setKeyRegeneration` |
| `window` | `1` (±1 step) | `0..=60` (`WindowTooLarge`) | `getWindow` / `setWindow` |
| `enforce_google_authenticator_compatibility` | `true` | power-of-2 Base32 length check | `setEnforceGoogleAuthenticatorCompatibility` |
| `strip_code_whitespace` | `false` | strips ASCII whitespace from user OTP codes when enabled | Rust option (off by default for PHP parity) |
| `secret` | `None` | stored in `Zeroizing<String>`, redacted in `Debug` | `getSecret` / `setSecret` |

### 2.3 Base32 & Secret Key Handling

- **Alphabet:** RFC 4648 uppercase Base32 `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`.
- **Encoding (`to_base32` / `base32_encode`):** Encodes raw bytes to unpadded uppercase Base32 (matching PHP `toBase32`).
- **Character stripping (`remove_invalid_chars`):** Removes every character not in `A-Z2-7` (case-sensitive, matching PHP `removeInvalidChars`).
- **Validation (`validate_secret`):**
  1. Maximum length: rejects secrets longer than `MAX_SECRET_KEY_LENGTH` (`1024` chars) with `Google2FaError::SecretKeyTooLong`.
  2. Valid characters: uppercases ASCII (`A-Z`, `2-7`), rejects any byte outside RFC 4648 Base32 (including `=`, whitespace, `0`, `1`, `8`, `9`, non-ASCII) with `Google2FaError::InvalidCharacters`.
  3. Empty check: empty secret returns `Google2FaError::SecretKeyTooShort`.
  4. Google Authenticator compatibility: when `enforce_google_authenticator_compatibility` is `true`, rejects any length that is not a power of 2 with `Google2FaError::IncompatibleWithGoogleAuthenticator`.
  5. Minimum length: rejects lengths `< 16` (`< 128` bits of Base32 character width, matching PHP `strlen($b32) * 8 < 128`) with `Google2FaError::SecretKeyTooShort`.
- **Decoding (`base32_decode`):**
  - Validates the secret as above.
  - Rejects invalid unpadded RFC 4648 Base32 lengths (`len % 8` in `{1, 3, 6}`) and non-zero canonical trailing pad bits with `Google2FaError::InvalidBase32Length` / `Google2FaError::NonCanonicalBase32`.
  - Returns `Zeroizing<Vec<u8>>` so decoded key material is zeroed on drop.
- **Secret Generation (`generate_secret_key(length)` / `generate_secret_key_with_prefix(length, prefix)`):**
  - Uses OS CSPRNG (`getrandom::fill`) with unbiased 5-bit uniform selection (`byte & 0x1F`) from the 32-character RFC 4648 alphabet.
  - When `prefix` is non-empty, encodes `prefix` bytes with `to_base32` and appends `length` random Base32 characters (matching PHP `generateBase32RandomKey($length, $prefix)`).
  - Validates total length against `MAX_SECRET_KEY_LENGTH` before allocating, and runs `validate_secret` on the result.

### 2.4 HOTP & TOTP Generation

- `get_timestamp(unix_secs: u64) -> u64`: `unix_secs / key_regeneration`.
- `oath_hotp(secret, counter)`:
  1. If `secret.len() < 8`, returns `Google2FaError::SecretKeyTooShort` (matching PHP `oathTotp`).
  2. Decodes Base32 `secret` into a `Zeroizing<Vec<u8>>` buffer.
  3. Computes HMAC (`SHA1`, `SHA256`, or `SHA512`) over `counter.to_be_bytes()` (full 64-bit big-endian per RFC 4226/6238).
  4. Applies RFC 4226 dynamic truncation:
     - `offset = (hash[hash.len() - 1] & 0x0F) as usize`
     - `binary = u32::from_be_bytes(hash[offset..offset + 4]) & 0x7FFF_FFFF`
     - Writes the lowest `digits` decimal digits of `binary`, left-padded with `'0'`, with a loop of exactly `digits` divisions by the constant `10` (no magnitude-dependent formatting), into a zeroizing fixed buffer. The digest itself is held in a zeroizing fixed buffer.
  - Public `oath_truncate(hash)` returns PHP's `oathTruncate` string exactly: `substr((string) $binary, -$digits)`, so it is not left-padded but keeps zeros that lead the kept suffix (`1_034_567` with 6 digits is `"034567"`).
- `oath_totp(secret, counter)`: alias for `oath_hotp(secret, counter)` matching PHP's `oathTotp($secret, $counter)` where `$counter` is the time-step counter.
- `oath_totp_at(secret, unix_secs)`: computes TOTP at a raw Unix timestamp (`oath_totp(secret, get_timestamp(unix_secs))`).
- `get_current_otp(secret)`: computes TOTP using current UTC system time.

### 2.5 Verification & Replay Protection

- **Constant-time comparison:** Uses `subtle::ConstantTimeEq` over UTF-8 byte slices. Evaluates every step in `[start..=end]` without early exit so timing does not leak which step in the window matched.
- **Window bounds:** Effective window must satisfy `window <= MAX_WINDOW` (`60`); exceeding it returns `Google2FaError::WindowTooLarge`.
- **Code validation:** Optionally strips ASCII whitespace if `strip_code_whitespace` is enabled. After validating the secret and window, non-ASCII-digit or wrong-length codes cleanly return `Ok(false)` / `Ok(None)`.
- **Methods:**
  - `verify_key(secret, code) -> Result<bool, Google2FaError>` (current time, configured window)
  - `verify_key_at(secret, code, unix_secs) -> Result<bool, Google2FaError>` (given Unix seconds, configured window)
  - `verify_key_with_window(secret, code, window, unix_secs) -> Result<bool, Google2FaError>` (given window and Unix seconds)
  - `verify(code, secret) -> Result<bool, Google2FaError>` (argument-swapped alias matching PHP `verify($key, $secret)`)
  - `verify_key_newer(secret, code, old_timestamp, window) -> Result<Option<u64>, Google2FaError>` (current time; rejects any matched counter `<= old_timestamp`)
  - `verify_key_newer_at(secret, code, old_timestamp, window, unix_secs) -> Result<Option<u64>, Google2FaError>` (given Unix seconds; returns `Ok(Some(matched_counter))` or `Ok(None)`)
  - `verify_at_counter(secret, code, window, counter, old_counter) -> Result<Option<u64>, Google2FaError>` (counter-based API matching PHP `verifyKey($secret, $key, $window, $timestamp, $oldTimestamp)`)

### 2.6 Key URI Generation (`get_qr_code_url`)

Produces:

```text
otpauth://totp/{rawurlencode(company)}:{rawurlencode(holder)}?secret={secret}&issuer={rawurlencode(company)}&algorithm={ALG}&digits={digits}&period={period}
```

- Uses strict RFC 3986 percent-encoding (unreserved: `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`; uppercase hex `%XX`), matching PHP `rawurlencode`.
- **Security hardening:** Rejects ASCII control characters (`\r`, `\n`, NUL, `0x00..=0x1F`, `0x7F`) in `company` and `holder`, and validates `secret` (uppercase RFC 4648 Base32) before interpolating into the URI so query parameters cannot be injected.

## 3. Laravel Adapter Crate (`laravel-rust-google2fa`)

Re-exports all public items from `laravel-rust-google2fa-core` and adds the `laravel-rust` 0.3 integration matching `pragmarx/google2fa-laravel` v3.0.1:

- `Google2FaConfig` & `ErrorMessages`: typed configuration matching every key in `config/google2fa.php` (`enabled`, `lifetime`, `keep_alive`, `session_var`, `otp_input`, `window`, `forbid_old_passwords`, `throw_exceptions`, `error_messages`) plus core TOTP settings, with `from_env(&Env)` reading `OTP_ENABLED`, `OTP_LIFETIME`, `OTP_KEEP_ALIVE`, and `OTP_THROW_EXCEPTION`.
- `Google2FaService`: application singleton exposing the configured `Google2Fa` engine and config.
- `Google2FaServiceProvider`: implements `laravel::foundation::ServiceProvider`, seeding `Google2FaConfig` from environment and registering `Google2FaService` as a singleton.
- `OtpStatus`: `#[non_exhaustive]` enum (`Empty`, `Valid`, `Invalid`) matching `Constants::OTP_*`.
- `TwoFactorSession` trait with `LaravelSessionStore` (wrapping `laravel::session::Session`) and `MemorySessionStore` (for tests).
- `Authenticator`: session-backed and stateless (`boot_stateless`) 2FA state machine implementing `is_activated`, `is_authenticated`, `check_otp`, `login`, `logout`, `two_factor_auth_still_valid`, `password_expired` (with `lifetime` + `keep_alive`), `forbid_old_passwords` replay tracking, `login_via_remember`, HTTP challenge status code selection (`200` on GET/valid, `400` on empty, `422` on invalid), and error message lookup.
- `HasTwoFactorSecret` trait for `Authenticatable` user models.
- `Google2FaMiddleware<U>` & `Google2FaStatelessMiddleware<U>`: `laravel::http::Middleware` implementations for stateful (session-backed) and stateless (API) routes, returning JSON errors when `wants_json()` is true or delegating to a configurable challenge handler.

## 4. Intentional Divergences from PHP

1. **QR code image rendering (`getQRCodeInline` / `qrcode_image_backend`)**: Omitted from `laravel-rust-google2fa`; `get_qr_code_url` produces the `otpauth://` URI and image rendering is delegated to dedicated QR crates such as `laravel-rust-qrcode` (same pattern as BookStack's `TotpService`).
2. **64-bit HOTP counter encoding**: Rust encodes the full 64-bit big-endian counter per RFC 4226/6238 instead of PHP's `pack('N*', 0, $counter)` which truncates counters above `u32::MAX` (identical for all timestamps up to year 6053 at 30-second periods).
3. **Strict Base32 decoding & bounded limits**: Rust enforces `MAX_SECRET_KEY_LENGTH` (`1024`), `MAX_WINDOW` (`60`), valid RFC 4648 unpadded lengths, and canonical zero trailing bits, whereas PHP accepts unbounded windows/lengths and silently ignores trailing bits in non-canonical Base32 strings.
4. **URI parameter validation in `get_qr_code_url`**: Rust validates `secret` and rejects ASCII control characters in `company` and `holder` to prevent URI/query injection, returning `Result<String, Google2FaError>`.
5. **`verify_key_newer` return type**: Rust returns `Result<Option<u64>, Google2FaError>` (always yielding the matched time-step counter even when `old_timestamp` is `None`), replacing PHP's untyped `bool|int` return value.
6. **Laravel middleware, views, events, and facades**: Adapted to `laravel-rust` 0.3 idioms (`ServiceProvider`, `Middleware`, `HasTwoFactorSecret` trait, typed `Google2FaConfig`, configurable challenge responder) instead of PHP's dynamic Eloquent column lookup, Blade views, global `Facade`, and Laravel 5.3 compatibility events.
