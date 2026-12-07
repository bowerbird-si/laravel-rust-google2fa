//! Fuzzes strict Base32 decoding, encoding, and `remove_invalid_chars` for panics and round-trip
//! invariants.

#![no_main]

use laravel_rust_google2fa_core::{
    Google2Fa, Google2FaError, MAX_SECRET_KEY_LENGTH, VALID_FOR_B32, base32_encode, remove_invalid_chars,
    to_base32,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * MAX_SECRET_KEY_LENGTH {
        return;
    }

    // Encoding: always uppercase Base32, unpadded, and the two spellings agree.
    let encoded = to_base32(data);
    assert_eq!(encoded, base32_encode(data));
    assert_eq!(encoded.len(), (data.len() * 8).div_ceil(5));
    assert!(encoded.bytes().all(|b| VALID_FOR_B32.as_bytes().contains(&b)));

    let lenient = Google2Fa::new().with_enforce_google_authenticator_compatibility(false);
    let strict = Google2Fa::new();

    // Round trip: every encoding of 10..=640 bytes decodes back to the same bytes.
    if (10..=640).contains(&data.len()) {
        match lenient.base32_decode(&encoded) {
            Ok(decoded) => assert_eq!(decoded.as_slice(), data),
            Err(error) => panic!("encoded input failed to decode: {error:?}"),
        }
        // Lowercase input decodes to the same bytes (PHP `strtoupper`).
        let lower = encoded.to_ascii_lowercase();
        if let Ok(decoded) = lenient.base32_decode(&lower) {
            assert_eq!(decoded.as_slice(), data);
        }
    }

    // Arbitrary text: decoding never panics, and anything accepted re-encodes canonically.
    let text = String::from_utf8_lossy(data);
    for engine in [&lenient, &strict] {
        match engine.base32_decode(&text) {
            Ok(decoded) => {
                assert_eq!(to_base32(&decoded), text.to_ascii_uppercase());
                if engine.enforce_google_authenticator_compatibility() {
                    assert!(text.len().is_power_of_two());
                }
            }
            Err(
                Google2FaError::InvalidCharacters
                | Google2FaError::SecretKeyTooShort { .. }
                | Google2FaError::SecretKeyTooLong { .. }
                | Google2FaError::InvalidBase32Length { .. }
                | Google2FaError::NonCanonicalBase32
                | Google2FaError::IncompatibleWithGoogleAuthenticator { .. },
            ) => {}
            Err(other) => panic!("unexpected decode error: {other:?}"),
        }
    }

    // `remove_invalid_chars` keeps only alphabet characters, in order, and is idempotent.
    let cleaned = remove_invalid_chars(&text);
    assert!(cleaned.bytes().all(|b| VALID_FOR_B32.as_bytes().contains(&b)));
    assert_eq!(remove_invalid_chars(&cleaned), cleaned);
    assert!(cleaned.len() <= text.len());
});
