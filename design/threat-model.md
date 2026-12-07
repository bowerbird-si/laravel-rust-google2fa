# Threat model — `laravel-rust-google2fa`

`laravel-rust-google2fa` is a second authentication factor. `laravel-rust-google2fa-core` generates
TOTP secrets, computes and verifies RFC 4226 HOTP and RFC 6238 TOTP codes, and builds `otpauth://`
provisioning URIs. `laravel-rust-google2fa` adds the Laravel for Rust service, a session-backed and a
stateless `Authenticator`, and two HTTP middlewares that gate routes on a valid one-time password.
A defect here either lets an attacker who already has a user's password skip the second factor, or
leaks the shared secret that defines every future code.

## Assets and trust boundaries

- **Shared secrets:** each user's Base32 TOTP secret (stored by the application, read through
  `HasTwoFactorSecret`) and the raw key bytes it decodes to. Whoever holds a secret can mint valid
  codes forever.
- **One-time passwords:** codes submitted by users (attacker-controlled input) and the expected codes
  computed for each step of the verification window.
- **2FA session state:** `google2fa.auth_passed`, `google2fa.auth_time`, `google2fa.auth_binding`
  and `google2fa.otp_timestamp` in the Laravel session; whoever controls them is treated as having
  passed 2FA for that user and credential.
- **Configuration:** `Google2FaConfig` (enabled flag, lifetime, keep-alive, window,
  `forbid_old_passwords`) and the `OTP_*` environment variables that seed it.
- **Process resources:** CPU and memory of the host application.

Trust boundaries:

1. **HTTP request → middleware:** the request body (`one_time_password`), query string, headers and
   cookies are untrusted.
2. **Application database → `HasTwoFactorSecret`:** the stored secret is trusted to be the user's,
   but may be malformed (empty, legacy padding, wrong alphabet, oversized).
3. **Library → caller:** `company`, `holder` and `secret` passed to `get_qr_code_url` may come from
   user profile fields; the URI is rendered into a QR code that a phone app parses.
4. **Library → logs and error pages:** `Debug` output and error messages may reach logs, panic
   messages or debug error pages.
5. **Library → OS:** randomness from the OS CSPRNG and the wall clock.

## Threats and mitigations

### T1 — Brute-forcing codes and window amplification

- **Risk:** a 6-digit code has 10^6 values. Each extra window step adds another accepted code, so a
  window of `w` accepts `2w + 1` codes per attempt. An unbounded window (PHP accepts any integer)
  turns verification into a near-certain guess and an unbounded loop of HMAC work per request.
- **Mitigation:**
  - The window is capped at `MAX_WINDOW = 60` in every entry point:
    `Google2Fa::set_window` / `with_window` (`crates/core/src/lib.rs`), the per-call override in
    `Google2Fa::verify_at_counter` (`crates/core/src/lib.rs`), the defensive re-check in
    `totp::find_valid_otp_constant_time` (`crates/core/src/totp.rs`), and
    `Google2FaConfig::with_window` (`crates/laravel-rust-google2fa/src/config.rs`). Larger values
    return `Google2FaError::WindowTooLarge`.
  - The default window stays `1` (PHP parity) and digit counts are limited to `1..=10`
    (`totp::checked_digits`), so the per-request work is at most 121 HMACs.
  - Candidate codes of the wrong length or containing anything but ASCII digits are rejected before
    any HMAC work (`find_valid_otp_constant_time`).
- **Residual risk:** the package does not rate-limit. `docs/security.md` tells applications to
  throttle verification per user and per IP; without that, a 6-digit code with window `1` falls to
  roughly 333,000 online guesses on average.

### T2 — Timing side channels in code verification

- **Risk:** an early-exit comparison leaks how many leading digits matched; an early exit across the
  window leaks which time-step matched (and so the user's clock drift); formatting an expected code
  with `format!` takes time that depends on its magnitude.
- **Mitigation:**
  - `find_valid_otp_constant_time` computes every step in `[start..=end]`, compares each expected code
    with `subtle::ConstantTimeEq`, and records the first match with `Choice` and
    `ConditionallySelectable` instead of a branch.
  - Expected codes are rendered by `totp::write_padded_digits`, which always runs exactly `digits`
    divisions by the constant `10` into a fixed buffer, so neither the digits nor their count
    influence timing. Dynamic truncation (`totp::dynamic_truncate`) scans every in-bounds candidate
    offset (`0..=15` for all HMAC digests) in fixed order and selects the 4-byte word with
    `subtle::ConditionallySelectable`, avoiding a secret-dependent memory address lookup.
  - The early returns before the loop depend only on public values: the candidate's length and
    character class (chosen by the attacker), the configured digit count and window, and
    `old_counter`.
- **Residual risk:** the number of HMACs depends on `old_counter` and the window, which are not
  secret. Whether verification succeeded is observable by design. Rust and LLVM give no formal
  constant-time guarantee; `subtle` is a best-effort barrier.

### T3 — Timing side channels in Base32 decoding and encoding

- **Risk:** the secret is decoded on every verification. Branches or table lookups indexed by secret
  characters can leak the secret through cache or branch-predictor timing (the reason PHP's
  `pragmarx/google2fa` decodes with `paragonie/constant_time_encoding`).
- **Mitigation:**
  - `base32::decode_symbol_ct`, `base32::ct_ascii_uppercase` and `base32::ct_in_range` decode and
    uppercase each byte with arithmetic masks, no branches or lookup tables.
    `validate_and_normalize_secret` and `decode_canonical_unpadded_base32` scan every byte and fold
    validity into one flag, with no early exit on the first invalid character.
  - `base32::encode_symbol_ct` encodes without a secret-indexed table, for `to_base32` and secret
    generation.
  - A unit test (`constant_time_helpers_match_reference_for_every_byte`) checks the helpers against a
    reference for all 256 byte values.
- **Residual risk:** the secret's length, and which validation error a malformed secret produces, are
  observable. Both describe stored configuration, not key bits of a valid secret.

### T4 — OTP replay within the validity window

- **Risk:** a code observed by an attacker (shoulder-surfing, phishing proxy, logs) stays valid for
  the whole window; without tracking, it can be replayed.
- **Mitigation:**
  - `Google2Fa::verify_key_newer` / `verify_key_newer_at` / `verify_at_counter` accept an
    `old_counter` and only consider steps `> old_counter`, and return the matched step so it can be
    persisted. `old_counter == u64::MAX` returns `None` without overflow; all bounds use
    `saturating_sub` / `saturating_add`, so counters at `0` and `u64::MAX` are safe (unit test
    `verification_edges_never_overflow`, fuzz target `verify_otp`).
  - With `forbid_old_passwords`, `Authenticator::check_otp` / `check_otp_for` updates
    `google2fa.otp_timestamp` via `TwoFactorSession::advance_u64_if_greater` and rejects the attempt
    if the counter did not strictly advance (`crates/laravel-rust-google2fa/src/authenticator.rs`,
    test `authenticator_clears_approval_on_secret_change_and_enforces_atomic_counter_advance`).
  - The `verify_otp` fuzz target asserts replay monotonicity: after a step is accepted, the same code
    is only ever accepted again at a strictly later step.
- **Residual risk:**
  - `forbid_old_passwords` is off by default (PHP parity) and is per session: `LaravelSessionStore`
    serializes concurrent counter advances across threads sharing a `Session` handle, but standard
    Laravel session drivers load and save snapshots per HTTP request, so concurrent HTTP requests or
    two separate sessions of the same user can still race unless the session backend serializes
    requests or the application persists the counter atomically on the user record. Stateless mode
    (`Google2FaStatelessMiddleware`) never stores it. `docs/security.md` tells applications that need
    strict single use to persist the counter on the user record and update it atomically.
  - `logout` (also called on lifetime expiry) forgets `otp_timestamp`, matching PHP; with a very large
    window a code could be accepted again after expiry.

### T5 — Non-canonical Base32 and character ambiguity

- **Risk:** permissive decoders accept several spellings of one key (non-zero trailing bits,
  impossible lengths, `=` padding, `0`/`O` and `1`/`I` confusion), which defeats secret
  de-duplication and hides corrupted secrets.
- **Mitigation:**
  - `validate_and_normalize_secret` follows PHP's order (characters, Google Authenticator
    power-of-two length, minimum 16 characters) and then rejects unpadded lengths with
    `len % 8` in `{1, 3, 6}` (`InvalidBase32Length`). `decode_canonical_unpadded_base32` rejects
    non-zero trailing bits (`NonCanonicalBase32`).
  - Only `A-Z` and `2-7` are accepted after ASCII uppercasing (PHP `strtoupper`); `=`, whitespace,
    `0`, `1`, `8`, `9` and every non-ASCII byte (including Unicode case-folding look-alikes such as
    `U+0130` and `U+212A`) are `InvalidCharacters` (unit test
    `non_ascii_and_whitespace_are_invalid_characters`).
  - Generated secrets mask the unused low bits of the last random symbol, so even non-power-of-two
    lengths are canonical (`base32::generate_secret_key_with_prefix`).
  - The `base32_decode` fuzz target asserts that every accepted secret re-encodes to its uppercase
    form and that every encoding of 10–640 bytes round-trips.
- **Residual risk:** none for the default configuration: power-of-two lengths of 16 or more are
  multiples of 8 and have no trailing bits. With Google Authenticator compatibility off, secrets PHP
  would accept (impossible lengths, non-zero trailing bits) are rejected; this is a documented
  difference from PHP.

### T6 — Weak randomness or biased secret generation

- **Risk:** a predictable or biased secret lets an attacker precompute codes.
- **Mitigation:**
  - `base32::generate_secret_key_with_prefix` fills a `Zeroizing` buffer from the OS CSPRNG
    (`getrandom::fill`) and keeps the low 5 bits of each byte. `256` is a multiple of `32`, so every
    symbol is uniform with no modulo bias (PHP uses `random_int(0, 31)`).
  - A CSPRNG failure returns `Google2FaError::RandomnessFailed`; there is no fallback generator.
  - The default length is 32 characters (160 bits), and lengths below 16 characters (80 bits) are
    rejected.
- **Residual risk:** for non-power-of-two lengths (Google Authenticator compatibility off), masking the
  last symbol's unused bits removes those bits of entropy (at most 4), which never matter for the
  decoded key. A prefix is encoded into the secret and adds no entropy.

### T7 — Secret leakage through `Debug`, `Display`, errors or memory

- **Risk:** secrets printed by `{:?}` in logs or panics, echoed in error messages, compared in
  non-constant time, or left in freed memory.
- **Mitigation:**
  - `impl fmt::Debug for Google2Fa` (`crates/core/src/lib.rs`) prints `[REDACTED]` for a stored
    secret (unit test `debug_redacts_secret`). `Google2FaConfig`, `Google2FaService`, `Authenticator`
    and the session stores hold no secrets.
  - `impl PartialEq for Google2Fa` compares stored secrets with `ConstantTimeEq`.
  - No `Google2FaError` variant carries secret material: secret errors report lengths only.
    `InvalidAlgorithm` echoes the algorithm name, which is configuration.
  - Stored default secrets are `Zeroizing<String>`; decoded keys are `Zeroizing<Vec<u8>>`;
    normalized copies, HMAC digests (`DigestBuffer`), expected codes (`OtpDigits`),
    whitespace-stripped candidate codes, and middleware-extracted OTP bodies are zeroized on drop.
    The middleware borrows the stored secret directly from the resolved user without cloning it. The
    `zeroize` features of `hmac`, `sha1` and `sha2` wipe the MAC state, which holds the key-derived
    inner and outer pads.
  - The middleware fails with an error, not a response containing the secret, when a stored secret
    is invalid (test `middleware_fails_closed_on_invalid_stored_secret`).
- **Residual risk:** the caller owns the `&str` secret it passes in and the `String` returned by
  `generate_secret_key`; the package cannot wipe those. Stack copies made by the compiler (for
  example, the digest returned by `finalize`) are wiped on a best-effort basis. Applications must
  encrypt secrets at rest (`docs/security.md`).

### T8 — `otpauth://` URI injection

- **Risk:** a `company` or `holder` containing `?`, `&`, `#`, `:`, `/`, CR/LF or NUL could add or
  override parameters (`&secret=`, `&issuer=`), split the label, or smuggle control characters into a
  QR payload; an unvalidated secret could carry `&issuer=evil`.
- **Mitigation:**
  - `qrcode::raw_url_encode` percent-encodes every byte outside RFC 3986 unreserved characters,
    matching PHP `rawurlencode` (fixtures `qr-unicode-and-specials`, `qr-rfc3986-unreserved-chars`).
  - `qrcode::reject_control_chars` rejects `0x00..=0x1F` and `0x7F` in `company` and `holder`
    (`InvalidQrParameter`), and `build_qr_code_url` validates the secret as canonical Base32 before
    interpolating it, so the secret contributes only `A-Z2-7`.
  - Parameters are fixed and ordered as in PHP: `secret`, `issuer`, `algorithm`, `digits`, `period`.
  - The `qr_code_url` fuzz target asserts that every produced URI is printable ASCII, has exactly one
    `?`, four `&`, one label `:`, no `#`, and the five parameters in order.
- **Residual risk:** `company` and `holder` are shown to the user by the authenticator app; the
  package does not judge whether they are misleading (for example, a look-alike issuer name).

### T9 — Laravel middleware and session pitfalls

- **Risk:** fail-open paths in the middleware: a disabled flag, a missing user or secret, a session
  without a timestamp, a malformed stored secret, an OTP read from a logged URL, or a fixed session.
- **Mitigation:**
  - **User and credential binding:** both `handle_middleware`
    (`crates/laravel-rust-google2fa/src/laravel_adapter.rs`) and every direct `Authenticator`
    authentication check (`authenticator.rs`) require a subject identifier (`user_subject` for
    `Authenticatable` users) and validate the active secret, computing a domain-separated SHA-256
    digest of `(subject, raw_secret)` stored in `google2fa.auth_binding` before honoring any cached
    session approval. Switching accounts in the same session, rotating a secret, removing a secret
    (unenrolling), logging out to a guest session, or encountering a malformed stored secret clears
    the stale approval (`logout`) so previously approved sessions cannot be reused if the old secret
    is restored (test
    `middleware_invalidates_approval_on_account_switch_rotation_and_malformed_secret`).
    `Authenticator::login_via_remember_user` uses the exact same `user_subject` encoding as
    `Google2FaMiddleware`.
  - **Fail closed on errors:** in `handle_middleware` (`crates/laravel-rust-google2fa/src/laravel_adapter.rs`)
    any invalid stored secret or `Authenticator::check_otp_for` error (clock before 1970) clears
    stale approval and becomes a `laravel::Error`; the protected handler never runs.
  - **Lifetime expiry:** `Authenticator::password_expired` logs out when `lifetime > 0` and either
    `now.abs_diff(auth_time) / 60 > lifetime` (matching PHP's `Carbon::diffInMinutes(..., true)` so
    a clock rollback larger than `lifetime` cannot extend the session) or `auth_time` is missing
    (PHP would treat a missing time as fresh; test
    `authenticator_expires_session_without_auth_time_when_lifetime_is_set`).
  - **Stateless bypass:** `Authenticator::boot_stateless` ignores the session entirely
    (`two_factor_auth_still_valid` returns `false`, `login` and `logout` are no-ops), so a stateless
    route demands an OTP on every request even when the session passed 2FA (test
    `middleware_enforces_2fa_and_persists_session`).
  - **OTP source:** `extract_otp_from_body` reads only the JSON or form body, never the query
    string, so codes do not end up in access logs (test `middleware_ignores_otp_in_query_string`).
    The default challenge responses carry `Cache-Control: no-store` (a custom `on_challenge`
    responder sets its own headers).
  - **Configuration:** `Google2FaConfig::from_env` parses `OTP_*` with `Env::get`, so a typo in
    `OTP_ENABLED` keeps 2FA on and is reported by `Env::validate` (test
    `from_env_accepts_framework_booleans_and_reports_invalid_values`). Window, digits and period are
    validated on write, so `build_google2fa` cannot produce an out-of-range engine.
- **Residual risk (documented, PHP parity):**
  - `enabled = false`, a guest request, or a user whose `google2fa_secret()` is `None` or empty passes
    through without a challenge. Applications must not let users clear their own secret without
    re-authentication.
  - The middleware does not regenerate the session ID after a successful OTP, matching PHP.
    Laravel's password login already regenerates it; applications that elevate an existing session
    should call `Session::regenerate` in their verification handler.
  - `lifetime = 0` (the default) and `keep_alive = true` keep a 2FA session valid for as long as the
    Laravel session lives.

### T10 — Oversized or malformed input (denial of service and panics)

- **Risk:** huge secrets, prefixes or windows exhausting memory or CPU; arithmetic overflow on
  counters; panics on short digests or unusual input.
- **Mitigation:**
  - Secrets over `MAX_SECRET_KEY_LENGTH = 1024` characters are rejected before any allocation
    (`validate_and_normalize_secret`); `base32::generate_secret_key_with_prefix` computes the
    encoded prefix length with checked arithmetic and enforces `MAX_SECRET_KEY_LENGTH` before
    encoding or allocating the prefix.
  - `period == 0` and digit counts outside `1..=10` are rejected on write
    (`set_key_regeneration`, `set_one_time_password_length`), so `get_timestamp` never divides by
    zero and truncation never overflows `u32`.
  - Short digests passed to `oath_truncate` return `InvalidDigestLength`.
  - The workspace forbids `unsafe_code` and denies `clippy::unwrap_used` and `clippy::expect_used`.
    The only `unreachable!` is the HMAC constructor, which accepts keys of any length.
  - Fuzz targets in `fuzz/` (`base32_decode`, `verify_otp`, `qr_code_url`) run the public core API on
    arbitrary bytes, including `u64::MAX` timestamps and counters, all algorithms, and digit counts
    `0..=12`. Each ran for 120 seconds without a finding before the first release.
- **Residual risk:** the HTTP body size limit is the framework's.

## Out of scope

- Storage and encryption of secrets at rest, recovery codes, and rate limiting (application
  responsibilities, listed in `docs/security.md`).
- QR image rendering (delegated to a QR crate).
- Compromise of the user's authenticator device or of the server's clock.
