# Troubleshooting

Diagnose `Google2FaError` and `AuthenticatorError` variants, body-only OTP input, Base32 validation errors, session expiry, and clock drift.

## Error reference

| Variant | Trigger | Typical fix |
| --- | --- | --- |
| `Google2FaError::SecretKeyTooShort` | Secret has fewer than `MIN_SECRET_KEY_LENGTH` (`16`) Base32 characters. | Generate secrets with `DEFAULT_SECRET_KEY_LENGTH` (`32`). |
| `Google2FaError::SecretKeyTooLong` | Secret exceeds `MAX_SECRET_KEY_LENGTH` (`1024`) Base32 characters (checked before encoding prefixes). | Use standard 160-bit (`32`-char) or 256-bit Base32 secrets. |
| `Google2FaError::InvalidCharacters` | Secret contains characters outside RFC 4648 (`A-Z`, `2-7`), including `=`, `0`, `1`, `8`, `9`, hyphens, or spaces. | Strip formatting/padding with `remove_invalid_chars` or store canonical unpadded Base32. |
| `Google2FaError::IncompatibleWithGoogleAuthenticator` | Secret length is not a power of two (for example 20 chars) while Google Authenticator compatibility is on. | Use power-of-two lengths (`16`, `32`, `64`), or call `.with_enforce_google_authenticator_compatibility(false)`. |
| `Google2FaError::InvalidBase32Length` | Unpadded length has `len % 8` in `{1, 3, 6}` (cannot represent whole bytes). | Check for truncated or corrupted secrets in storage. |
| `Google2FaError::NonCanonicalBase32` | Unused trailing bits in the final Base32 character are non-zero. | Re-encode raw secret bytes with `to_base32` / `base32_encode` or generate fresh secrets with `generate_secret_key`. |
| `Google2FaError::InvalidAlgorithm` | Unrecognized algorithm name passed to `set_algorithm_str`. | Use `"sha1"`, `"sha256"`, or `"sha512"` (or `Algorithm::Sha1`/`Sha256`/`Sha512`). |
| `Google2FaError::WindowTooLarge` | Verification window exceeds `MAX_WINDOW` (`60`). | Keep `window` small (`1` is default; ±30 seconds). |
| `Google2FaError::InvalidOtpLength` | Digit length outside `1..=10`. | Use standard `6` (or `8`) digits. |
| `Google2FaError::InvalidPeriod` | Regeneration period set to `0` seconds. | Use a period `>= 1` second (`30` is standard). |
| `Google2FaError::InvalidQrParameter` | `company` or `holder` contains ASCII control characters (`\r`, `\n`, `\0`, `0x00..=0x1F`, `0x7F`). | Sanitize issuer/account labels before calling `get_qr_code_url`. |
| `Google2FaError::MissingSecret` | Method called without an explicit or default secret. | Pass `&secret` explicitly or set a default secret on `Google2Fa`. |
| `AuthenticatorError::EmptyOneTimePassword` | Empty OTP submitted to `require_one_time_password` when `throw_exceptions = true`. | Prompt the user to enter their 6-digit code. |

## Common symptoms and fixes

### Middleware returns `400 Bad Request` even though `?one_time_password=123456` is in the URL

- **Cause:** Unlike PHP's `$request->input()`, `Google2FaMiddleware` and `Google2FaStatelessMiddleware` read `one_time_password` exclusively from a JSON (`application/json`) or form (`application/x-www-form-urlencoded`) POST body so OTP codes never leak into access logs or referrer headers.
- **Fix:** Send the OTP in the request body instead of the query string:

```json
{ "one_time_password": "123456" }
```

### Users get `422 Unprocessable Entity` when typing spaces inside codes (e.g. `"123 456"`)

- **Cause:** `strip_code_whitespace` defaults to `false` for exact PHP parity, so whitespace characters cause verification to return `false` (`OtpStatus::Invalid`).
- **Fix:** Enable whitespace stripping on `Google2FaConfig` (or `Google2Fa`):

```rust
let cfg = Google2FaConfig::new().with_strip_code_whitespace(true);
```

### Existing legacy secrets fail with `IncompatibleWithGoogleAuthenticator` or `InvalidCharacters`

- **Cause:** Google Authenticator compatibility defaults to `true` (requiring power-of-two Base32 lengths such as `16` or `32`), and strict Base32 decoding rejects `=` padding, spaces, and lowercase/invalid characters.
- **Fix:** For non-power-of-two legacy secrets, opt out of power-of-two enforcement:

```rust
let cfg = Google2FaConfig::new()
    .with_enforce_google_authenticator_compatibility(false);
```

If legacy secrets contain `=` padding or hyphens, strip them before storage (and verify canonical decoding via `google2fa.base32_decode(&cleaned)`).

### Users are re-prompted for 2FA after rotating their secret or switching accounts

- **Cause:** `Google2FaMiddleware` and `Authenticator` bind every cached 2FA session to a SHA-256 digest of `(user_subject(&user), decoded_secret)` stored in `google2fa.auth_binding`. Switching accounts, rotating a secret, removing a secret, or encountering a malformed secret clears stale approval automatically.
- **Fix:** This is intentional security behavior. When restoring sessions via remember-me cookies, call `Authenticator::login_via_remember_user` so the stored binding matches the middleware's key.

### Middleware lets un-enrolled users or guests through without a challenge

- **Cause:** Matching `pragmarx/google2fa-laravel`, `Google2FaMiddleware` only enforces a 2FA challenge when `config.enabled()` is `true`, the request has an authenticated user, and `user.google2fa_secret()` returns `Some(non_empty_secret)`.
- **Fix:** Always place your authentication middleware before `Google2FaMiddleware`. If your application mandates 2FA enrollment for all users (or specific roles), add a separate middleware checking `user.google2fa_secret().is_none()` and redirecting to your 2FA setup page.

### Valid codes fail intermittently due to device clock skew

- **Cause:** Authenticator apps rely on wall-clock UTC time in 30-second steps. If either the server or the user's phone drifts by more than `(window * 30)` seconds, valid codes fail.
- **Fix:** Verify NTP synchronization on your servers first. The default `window` is `1` (±30 seconds); if you have a documented drift requirement, raise it cautiously (for example `.with_window(2)?` for ±60 seconds), and keep per-user rate limiting enabled.

### `OTP_ENABLED=disabled` or `OTP_LIFETIME=15m` seems ignored

- **Cause:** `Google2FaConfig::from_env` parses `OTP_*` variables via `Env::get`: booleans accept `true`/`false`, `1`/`0`, `on`/`off`, `yes`/`no`, `(true)`/`(false)`, and `OTP_LIFETIME` expects an integer number of minutes. An unparseable value keeps the fail-closed default (`enabled = true`, `lifetime = 0`) and records a validation error for `Env::validate()`.
- **Fix:** Use valid values (`OTP_ENABLED=false`, `OTP_LIFETIME=15`) and ensure your application runs `env.validate()` during boot.

## Next steps

- Copy complete enrollment, replay-blocking, and middleware recipes from the [Cookbook](cookbook.md).
- Review security boundaries and application obligations in [Security](security.md).
- Compare PHP `pragmarx/google2fa-laravel` differences in [Migrating from PHP](migrating-from-php.md).
