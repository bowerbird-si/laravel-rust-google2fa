//! Generate a TOTP secret, build an `otpauth://` provisioning URI, and verify a code with replay
//! protection.

use laravel_rust_google2fa::{DEFAULT_SECRET_KEY_LENGTH, Google2Fa, Google2FaError};

fn main() -> Result<(), Google2FaError> {
    let g2fa = Google2Fa::new();

    // 1. Generate a 32-character (160-bit) Base32 secret key.
    let secret = g2fa.generate_secret_key(DEFAULT_SECRET_KEY_LENGTH)?;

    // 2. Build the otpauth:// provisioning URI for authenticator apps (never log the URI or secret).
    let qr_url = g2fa.get_qr_code_url("Acme Corp", "account-1", &secret)?;
    assert!(qr_url.starts_with("otpauth://totp/Acme%20Corp:account-1?secret="));
    println!("Provisioning URI built ({} bytes).", qr_url.len());

    // 3. Verify a TOTP code with replay protection.
    let unix_secs = 1_700_000_000;
    let code = g2fa.oath_totp_at(&secret, unix_secs)?;
    let matched_step = g2fa.verify_key_newer_at(&secret, &code, None, Some(0), unix_secs)?;
    println!("Verified at time-step: {matched_step:?}");

    // Replaying the same code at the same time-step is rejected.
    let replay = g2fa.verify_key_newer_at(&secret, &code, matched_step, Some(0), unix_secs)?;
    assert_eq!(replay, None);
    println!("Replay rejected cleanly.");

    Ok(())
}
