//! Fuzzes `otpauth://` URI generation across arbitrary company, holder, and secret strings,
//! checking that the output never carries raw control characters or injected parameters.

#![no_main]

use laravel_rust_google2fa_core::Google2Fa;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\0');
    let company = parts.next().unwrap_or_default();
    let holder = parts.next().unwrap_or_default();
    let secret = parts.next().unwrap_or_default();

    for engine in [
        Google2Fa::new(),
        Google2Fa::new().with_enforce_google_authenticator_compatibility(false),
    ] {
        let Ok(url) = engine.get_qr_code_url(company, holder, secret) else {
            continue;
        };
        // Only printable ASCII: every other byte is percent-encoded or rejected.
        assert!(url.bytes().all(|b| (0x21..0x7F).contains(&b)), "{url:?}");
        assert!(url.starts_with("otpauth://totp/"));
        // Exactly one query string with the five fixed parameters, in PHP's order.
        assert_eq!(url.matches('?').count(), 1);
        assert_eq!(url.matches('&').count(), 4);
        assert!(!url.contains('#'));
        let Some((label, query)) = url["otpauth://totp/".len()..].split_once('?') else {
            panic!("missing query: {url:?}");
        };
        assert_eq!(label.matches(':').count(), 1);
        assert!(!label.contains('/'));
        let keys: Vec<&str> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, _)| k)
            .collect();
        assert_eq!(keys, ["secret", "issuer", "algorithm", "digits", "period"]);
        assert!(engine.base32_decode(secret).is_ok());
    }
});
