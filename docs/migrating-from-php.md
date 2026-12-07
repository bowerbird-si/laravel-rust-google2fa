# Migrating from PHP

Map `pragmarx/google2fa` v9.1.0 and `pragmarx/google2fa-laravel` v3.0.1 calls, configuration keys, and middleware to `laravel-rust-google2fa`.

## Core API mapping (`pragmarx/google2fa`)

| PHP (`PragmaRX\Google2FA\Google2FA`) | Rust (`laravel_rust_google2fa::Google2Fa`) |
| --- | --- |
| `new Google2FA()` | `Google2Fa::new()` |
| `generateSecretKey($length = 32, $prefix = '')` | `generate_secret_key(length)` / `generate_secret_key_with_prefix(length, prefix)` |
| `base32Decode($secret)` | `base32_decode(secret)` (returns `Zeroizing<Vec<u8>>`) |
| `toBase32($string)` | `to_base32(bytes)` / `base32_encode(bytes)` |
| `removeInvalidChars($string)` | `remove_invalid_chars(input)` |
| `getTimestamp()` | `current_timestamp()` / `get_timestamp(unix_secs)` |
| `oathTotp($secret, $counter)` | `oath_totp(secret, counter)` / `oath_hotp(secret, counter)` / `oath_totp_at(secret, unix_secs)` |
| `oathTruncate($hash)` | `oath_truncate(hash)` |
| `getCurrentOtp($secret)` | `get_current_otp(secret)` |
| `verifyKey($secret, $key, $window, $timestamp)` | `verify_key(secret, code)` / `verify_key_at(secret, code, unix_secs)` / `verify_key_with_window(secret, code, window, unix_secs)` |
| `verify($key, $secret)` | `verify(code, secret)` |
| `verifyKeyNewer($secret, $key, $oldTimestamp, $window, $timestamp)` | `verify_key_newer(secret, code, old_timestamp, window)` / `verify_key_newer_at(...)` / `verify_at_counter(...)` |
| `getQRCodeUrl($company, $holder, $secret)` | `get_qr_code_url(company, holder, secret)` |
| `setAlgorithm($alg)` / `getAlgorithm()` | `with_algorithm(Algorithm::...)` / `set_algorithm(...)` / `set_algorithm_str(...)` / `algorithm()` |
| `setOneTimePasswordLength($len)` | `with_one_time_password_length(digits)` / `set_one_time_password_length(digits)` |
| `setKeyRegeneration($secs)` | `with_key_regeneration(seconds)` / `set_key_regeneration(seconds)` |
| `setWindow($window)` / `getWindow($window)` | `with_window(window)` / `set_window(window)` / `window()` / `get_window(override)` |
| `setEnforceGoogleAuthenticatorCompatibility($bool)` | `with_enforce_google_authenticator_compatibility(bool)` |

## Laravel adapter mapping (`pragmarx/google2fa-laravel`)

| PHP (`pragmarx/google2fa-laravel`) | Rust (`laravel-rust-google2fa`) |
| --- | --- |
| `config/google2fa.php` | `Google2FaConfig` (seeded via `Google2FaConfig::from_env`) |
| `ServiceProvider` | `Google2FaServiceProvider` |
| `Facade` (`Google2FA::...`) | `Google2FaService` resolved from the container |
| `Middleware` | `Google2FaMiddleware::<User>::new()` |
| `MiddlewareStateless` | `Google2FaStatelessMiddleware::<User>::new()` |
| `Support\Authenticator` | `Authenticator::boot` / `Authenticator::boot_stateless` |
| `Constants::OTP_EMPTY` / `OTP_VALID` / `OTP_INVALID` | `OtpStatus::Empty` / `OtpStatus::Valid` / `OtpStatus::Invalid` |
| `otp_secret_column` on Eloquent model | `HasTwoFactorSecret` trait on your `Authenticatable` user |
| `Listeners\LoginViaRemember` | `Authenticator::login_via_remember_user` (or `Authenticator::login_via_remember` with `user_subject(&user)`, the JSON serialization of `user.auth_id()`) |

## Before and after

PHP (for example, BookStack's `TotpService`):

```php
$google2fa = new \PragmaRX\Google2FA\Google2FA();
$google2fa->setAlgorithm(\PragmaRX\Google2FA\Support\Constants::SHA1);

$secret = $google2fa->generateSecretKey();
$url = $google2fa->getQRCodeUrl($appName, $user->email, $secret);
$ok = $google2fa->verifyKey($secret, $code);
```

Rust:

```rust
use laravel_rust_google2fa::{Algorithm, DEFAULT_SECRET_KEY_LENGTH, Google2Fa, Google2FaError};

fn verify_example(app_name: &str, email: &str, code: &str) -> Result<(String, String, bool), Google2FaError> {
    let google2fa = Google2Fa::new().with_algorithm(Algorithm::Sha1);

    let secret = google2fa.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)?;
    let url = google2fa.get_qr_code_url(app_name, email, &secret)?;
    let ok = google2fa.verify_key(&secret, code)?;
    Ok((secret, url, ok))
}
```

## Deliberate differences from PHP

- **QR image rendering (`getQRCodeInline` / `qrcode_image_backend`):** `laravel-rust-google2fa` generates the `otpauth://` URI via `get_qr_code_url`. Render the SVG or PNG with a dedicated QR crate such as [`laravel-rust-qrcode`](https://oss.bowerbird.si/qrcode/).
- **Return type of `verify_key_newer`:** Rust returns `Result<Option<u64>, Google2FaError>` (always yielding `Some(matched_counter)` on match, even on the first login when `old_timestamp` is `None`), instead of PHP's untyped `bool|int`.
- **Full 64-bit HOTP counter:** Rust encodes `counter.to_be_bytes()` per RFC 4226/6238 rather than PHP's `pack('N*', 0, $counter)` (identical for all counters `<= u32::MAX`). Rust never checks time-steps below `0`; PHP does when `timestamp - window < 0`, which only happens in the first minutes of 1970.
- **Strict Base32, prefix handling & safety bounds:** Rust rejects non-canonical trailing Base32 bits, invalid unpadded lengths (`len % 8` in `{1, 3, 6}`), secrets longer than `1024` characters (checked before encoding any prefix), verification windows above `60`, digit counts outside `1..=10`, and a period of `0`. Rust also encodes a single-byte `b"0"` prefix to `"GA"` in `generate_secret_key_with_prefix` (PHP's `$prefix ? ... : ''` treats `"0"` as empty). With Google Authenticator compatibility on (the default), secrets PHP accepts never hit the Base32 checks.
- **URI parameter validation:** `get_qr_code_url` validates `secret`, rejects ASCII control characters in `company` and `holder` to prevent query-parameter injection, and writes the secret in uppercase (PHP inserts it as given).
- **Bound, fail-closed 2FA sessions:** cached 2FA approvals are bound to the authenticated user ID (`user_subject(&user)`, the JSON serialization of `user.auth_id()`) and a digest of the active TOTP secret (`google2fa.auth_binding`), so switching accounts, rotating or removing a secret, logging out to a guest session, or encountering a malformed stored secret clears stale approval and forces re-verification. Use `Authenticator::login_via_remember_user` (or pass `user_subject(&user)` to `Authenticator::login_via_remember`) so remember-me approvals match `Google2FaMiddleware`. With a non-zero `lifetime`, a session that has `auth_passed` but no `auth_time` counts as expired and is logged out (PHP's `Carbon::diffInMinutes(null)` treats it as fresh), and absolute minute differences expire sessions across clock rollbacks larger than `lifetime`.
- **OTP input from the body only:** the middlewares read `one_time_password` from a JSON or form-urlencoded body, never from the query string (PHP's `$request->input()` also reads the query string). Send codes in the POST body.
- **Laravel integration:** Uses typed `Google2FaConfig`, `HasTwoFactorSecret`, and a configurable `.on_challenge(...)` responder instead of PHP's dynamic model columns, Blade views, global `Facade`, and Laravel 5.3 compatibility events.

## Next steps

- Copy complete enrollment, atomic replay prevention, and middleware recipes from the [Cookbook](cookbook.md).
- Review constant-time guarantees and application obligations in [Security](security.md).
- Diagnose `Google2FaError` variants and middleware behavior in [Troubleshooting](troubleshooting.md).
