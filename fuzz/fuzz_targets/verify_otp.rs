//! Fuzzes HOTP/TOTP generation and verification across arbitrary secrets, codes, windows,
//! algorithms, digit counts, and timestamps, checking for panics and replay monotonicity.

#![no_main]

use laravel_rust_google2fa_core::{Algorithm, Google2Fa, MAX_WINDOW};
use libfuzzer_sys::fuzz_target;

/// Replay monotonicity: after accepting `step`, a code is either rejected or accepted only at a
/// strictly later time-step (short codes can legitimately repeat inside the window).
fn assert_newer(result: &Result<Option<u64>, laravel_rust_google2fa_core::Google2FaError>, step: u64) {
    match result {
        Ok(None) => {}
        Ok(Some(next)) => assert!(*next > step, "replayed step {next} <= {step}"),
        Err(error) => panic!("valid secret failed on replay check: {error:?}"),
    }
}

fn u64_at(data: &[u8], index: usize) -> u64 {
    let mut bytes = [0u8; 8];
    for (slot, byte) in bytes.iter_mut().zip(data.iter().skip(index)) {
        *slot = *byte;
    }
    u64::from_le_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 28 || data.len() > 4096 {
        return;
    }
    let algorithm = match data[0] % 3 {
        0 => Algorithm::Sha1,
        1 => Algorithm::Sha256,
        _ => Algorithm::Sha512,
    };
    // 0 and 11..=255 exercise the rejection path; 1..=10 are valid.
    let digits = u32::from(data[1] % 13);
    let window = u64::from(data[2]) % (MAX_WINDOW + 4);
    let period = u64::from(data[3] % 120);
    let enforce = data[3] & 0x80 != 0;
    let unix_secs = u64_at(data, 4);
    let counter = u64_at(data, 12);
    let old = u64_at(data, 20);

    let rest = String::from_utf8_lossy(&data[28..]);
    let mut parts = rest.splitn(2, '\0');
    let secret = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();

    let mut g2fa = Google2Fa::new()
        .with_algorithm(algorithm)
        .with_enforce_google_authenticator_compatibility(enforce)
        .with_strip_code_whitespace(data[2] & 0x80 != 0);
    if g2fa.set_one_time_password_length(digits).is_err() {
        assert!(digits == 0 || digits > 10);
        return;
    }
    if g2fa.set_key_regeneration(period).is_err() {
        assert_eq!(period, 0);
        return;
    }
    if g2fa.set_window(window).is_err() {
        assert!(window > MAX_WINDOW);
        return;
    }

    // Generation never panics; valid codes have exactly `digits` ASCII digits.
    let hotp = g2fa.oath_hotp(secret, counter);
    let totp = g2fa.oath_totp_at(secret, unix_secs);
    if let Ok(otp) = &hotp {
        assert_eq!(otp.len(), digits as usize);
        assert!(otp.bytes().all(|b| b.is_ascii_digit()));
    }
    if let Ok(otp) = &totp {
        assert_eq!(otp.len(), digits as usize);
        // A freshly generated code always verifies at the same instant.
        assert_eq!(g2fa.verify_key_at(secret, otp, unix_secs), Ok(true));
        let matched = g2fa.verify_key_newer_at(secret, otp, None, None, unix_secs);
        let Ok(Some(step)) = matched else {
            panic!("fresh code did not verify with verify_key_newer_at: {matched:?}");
        };
        // Replay monotonicity: the code can never be accepted again at or before `step`.
        assert_newer(
            &g2fa.verify_key_newer_at(secret, otp, Some(step), None, unix_secs),
            step,
        );
        let later = step.saturating_add(old % 4);
        assert_newer(
            &g2fa.verify_key_newer_at(secret, otp, Some(later), None, unix_secs),
            later,
        );
    }

    // Arbitrary candidate codes: never panic, and any match lies inside the window and after `old`.
    let current = g2fa.get_timestamp(unix_secs);
    match g2fa.verify_key_newer_at(secret, code, Some(old), None, unix_secs) {
        Ok(Some(step)) => {
            assert!(step > old);
            assert!(step >= current.saturating_sub(window));
            assert!(step <= current.saturating_add(window));
            assert_newer(
                &g2fa.verify_key_newer_at(secret, code, Some(step), None, unix_secs),
                step,
            );
        }
        Ok(None) | Err(_) => {}
    }
    let _ = g2fa.verify_key_at(secret, code, unix_secs);
    let _ = g2fa.verify_key_with_window(secret, code, window, unix_secs);
    let _ = g2fa.verify_at_counter(secret, code, Some(window), counter, Some(old));
});
