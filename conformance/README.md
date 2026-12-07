# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every core TOTP, HOTP, Base32, and
provisioning-URI case in `cases/` through `pragmarx/google2fa` (`v9.1.0`) and writes the results to
`fixtures/`. The Rust tests compare `laravel-rust-google2fa-core` against those fixtures; the
Laravel adapter (`pragmarx/google2fa-laravel v3.0.1` config, service provider, session
`Authenticator`, and HTTP middlewares) is covered by Rust integration tests in
`crates/laravel-rust-google2fa/tests/laravel_adapter.rs`.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project that pins pragmarx/google2fa v9.1.0
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The php-parity skill describes cases, diffs and differences from PHP.
