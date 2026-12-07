# Security

Security properties enforced by `laravel-rust-google2fa`, trust boundaries around secrets and one-time passwords, and controls your application must still provide.

## What the package enforces

- **OS CSPRNG secret generation:** `generate_secret_key` and `generate_secret_key_with_prefix` draw entropy from the operating system via `getrandom` with uniform 5-bit indexing (`256 % 32 == 0`, zero modulo bias).
- **Constant-time OTP comparison:** Verification uses `subtle::ConstantTimeEq` and evaluates the full `[start..=end]` window without early exit on match, preventing timing leaks of both code digits and matched time-steps. Expected codes are rendered with a fixed number of operations, and Base32 secrets are decoded and encoded without secret-dependent branches or table lookups.
- **Replay protection:** `verify_key_newer` and `verify_key_newer_at` reject any time-step counter less than or equal to the last verified counter. When `forbid_old_passwords` is enabled in `Google2FaConfig`, `Authenticator` persists the last verified time-step counter in the session automatically.
- **Secret memory hygiene:** Decoded raw key bytes, stored default secrets, HMAC digests and expected codes are wrapped in `zeroize::Zeroizing` buffers, and the HMAC state is zeroized on drop, so key material is wiped. `Google2Fa`'s `Debug` implementation prints `[REDACTED]` instead of the secret, and its `PartialEq` compares secrets in constant time.
- **Strict Base32 canonicality:** Decoding rejects non-RFC-4648 characters (including `=` padding), invalid unpadded lengths (`len % 8` in `{1, 3, 6}`), and non-zero trailing bits so attackers cannot submit alternate Base32 encodings of the same key.
- **URI injection prevention:** `get_qr_code_url` validates the Base32 secret and rejects ASCII control characters (`\r`, `\n`, NUL, `0x00..=0x1F`, `0x7F`) in `company` and `holder` before percent-encoding per RFC 3986.
- **Bounded work:** Verification windows are capped at `MAX_WINDOW` (`60`) and secrets at `MAX_SECRET_KEY_LENGTH` (`1024`) to prevent CPU and memory exhaustion.
- **Fail-closed middleware:** An invalid stored secret makes the middleware return an error instead of running the route. With a non-zero `lifetime`, a 2FA session without an `auth_time` counts as expired. The middlewares read the code from the request body only, never the query string.
- **Checked configuration:** `Google2FaConfig::from_env` parses `OTP_*` variables with the framework's `Env::get`; a value that doesn't parse keeps the default (2FA stays enabled) and is reported by `Env::validate`.

## What your application must still do

- **Encrypt secrets at rest:** Store each user's Base32 TOTP secret encrypted in your database (for example, using Laravel's `Crypt` or encrypted model columns) and never log it or include it in error payloads.
- **Rate-limit OTP attempts:** A 6-digit TOTP code has only 1,000,000 possibilities per 30-second step. Always apply per-user and per-IP rate limiting (for example, at most 5 failed attempts per minute) on verification routes.
- **Persist the last verified counter across sessions:** Session-level `forbid_old_passwords` prevents replays within one session. For cross-session replay protection (such as concurrent logins or stateless APIs), store the counter returned by `verify_key_newer` in your database alongside the user record and update it atomically.
- **Keep `window` small:** Use the default window of `1` (±30 seconds) unless you have a documented clock-drift requirement. Larger windows weaken brute-force resistance.
- **Keep OTP codes out of URLs:** Submit OTP codes in POST request bodies (JSON or form-urlencoded), never in query strings where they would appear in server access logs and browser history.
- **Know when the middleware lets requests through:** `enabled = false`, a guest request, or a user whose `google2fa_secret()` is `None` or empty passes without a challenge. Don't let users clear their own secret without re-authenticating.
- **Regenerate the session when 2FA elevates it:** the middleware doesn't change the session ID after a successful code (neither does PHP). If a session can exist before the password login regenerated it, call `Session::regenerate` in your verification handler.
- **Bound the 2FA session:** the default `lifetime = 0` with `keep_alive = true` keeps 2FA valid for as long as the Laravel session lives. Set `OTP_LIFETIME` when that is too long.
- **Provide recovery codes:** Offer single-use hashed recovery codes so users locked out of their authenticator device can regain access safely.

## Reporting vulnerabilities

Report security issues privately by following [SECURITY.md](../SECURITY.md).
