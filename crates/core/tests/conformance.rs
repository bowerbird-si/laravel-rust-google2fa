//! Compare every conformance case with the committed PHP 8.4 oracle output.

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use laravel_rust_google2fa_core::{Algorithm, Google2Fa, Google2FaError};
use serde_json::{Value, json};

#[test]
fn php_fixtures() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance");
    let mut groups = json_files(&root.join("cases"))?;
    groups.sort();
    let mut fixture_groups = json_files(&root.join("fixtures"))?;
    fixture_groups.sort();
    assert_eq!(groups, fixture_groups);
    assert!(!groups.is_empty());

    let mut total_cases = 0usize;
    let mut failures = Vec::new();

    for group in groups {
        let cases: Value = serde_json::from_slice(&fs::read(root.join("cases").join(&group))?)?;
        let fixtures: Value = serde_json::from_slice(&fs::read(root.join("fixtures").join(&group))?)?;

        let provenance = &fixtures["generated_by"];
        assert!(required_str(&provenance["php"])?.starts_with("8.4."));
        assert_eq!(provenance["packages"]["pragmarx/google2fa"], "v9.1.0");

        let cases = cases["cases"].as_array().ok_or("missing cases array")?;
        let fixtures = fixtures["cases"].as_array().ok_or("missing fixtures array")?;
        assert_eq!(cases.len(), fixtures.len(), "{group:?}");
        assert!(!cases.is_empty(), "{group:?}");

        for (case, fixture) in cases.iter().zip(fixtures) {
            assert_eq!(case["id"], fixture["id"], "{group:?}");
            total_cases += 1;
            let actual = evaluate(case).map_err(|error| format!("{}: {error}", case["id"]))?;
            if actual != fixture["out"] {
                failures.push(format!(
                    "{}: expected {}, got {actual}",
                    case["id"], fixture["out"]
                ));
            }
        }
    }

    let parity_toml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity.toml"))?;
    let declared_count = parse_declared_fixture_count(&parity_toml)?;
    assert_eq!(
        total_cases, declared_count,
        "executed fixture count ({total_cases}) does not match parity.toml [fixtures] count ({declared_count})"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn verify_alias_accepts_code_then_secret_directly() -> Result<(), Google2FaError> {
    let g2fa = Google2Fa::new().with_window(1)?;
    let secret = "ADUMJO5634NPDEKW";
    let code = g2fa.get_current_otp(secret)?;
    assert!(g2fa.verify(&code, secret)?);
    // Swapping arguments passes the 6-digit code as the secret, which must fail validation.
    assert!(g2fa.verify(secret, &code).is_err());
    Ok(())
}

fn parse_declared_fixture_count(parity_toml: &str) -> Result<usize, Box<dyn Error>> {
    let mut in_fixtures = false;
    for line in parity_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_fixtures = trimmed == "[fixtures]";
            continue;
        }
        if in_fixtures && let Some(rest) = trimmed.strip_prefix("count") {
            let value = rest
                .trim()
                .strip_prefix('=')
                .ok_or("malformed fixtures.count")?
                .trim();
            return Ok(value.parse::<usize>()?);
        }
    }
    Err("missing [fixtures] count in parity.toml".into())
}

fn json_files(dir: &Path) -> Result<Vec<OsString>, Box<dyn Error>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|ext| ext == "json") {
            files.push(entry.file_name());
        }
    }
    Ok(files)
}

fn required_str(value: &Value) -> Result<&str, Box<dyn Error>> {
    value.as_str().ok_or_else(|| "expected a JSON string".into())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let s = std::str::from_utf8(chunk)?;
        out.push(u8::from_str_radix(s, 16)?);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn error_to_json(err: Google2FaError) -> Value {
    let code = match err {
        Google2FaError::SecretKeyTooShort { .. } => "secret_key_too_short",
        Google2FaError::InvalidCharacters => "invalid_characters",
        Google2FaError::IncompatibleWithGoogleAuthenticator { .. } => {
            "incompatible_with_google_authenticator"
        }
        Google2FaError::InvalidAlgorithm { .. } => "invalid_algorithm",
        other => return json!({ "error": format!("{other:?}") }),
    };
    json!({ "error": code })
}

fn build_engine(case: &Value) -> Result<Google2Fa, Google2FaError> {
    let mut g2fa = Google2Fa::new();
    if let Some(alg) = case.get("algorithm").and_then(Value::as_str) {
        let parsed: Algorithm = alg.parse()?;
        g2fa.set_algorithm(parsed);
    }
    if let Some(digits) = case.get("digits").and_then(Value::as_u64) {
        g2fa.set_one_time_password_length(digits as u32)?;
    }
    if let Some(period) = case.get("period").and_then(Value::as_u64) {
        g2fa.set_key_regeneration(period)?;
    }
    if let Some(window) = case.get("window").and_then(Value::as_u64) {
        g2fa.set_window(window)?;
    }
    if let Some(enforce) = case.get("enforce_ga").and_then(Value::as_bool) {
        g2fa.set_enforce_google_authenticator_compatibility(enforce);
    }
    Ok(g2fa)
}

fn evaluate(case: &Value) -> Result<Value, Box<dyn Error>> {
    let mut g2fa = match build_engine(case) {
        Ok(engine) => engine,
        Err(err) => return Ok(error_to_json(err)),
    };

    let result: Result<Value, Google2FaError> = match required_str(&case["fn"])? {
        "oath_totp" => {
            let secret = required_str(&case["secret"])?;
            if let Some(unix_secs) = case.get("unix_secs").and_then(Value::as_u64) {
                g2fa.oath_totp_at(secret, unix_secs).map(Value::String)
            } else {
                let counter = case["counter"].as_u64().ok_or("missing counter")?;
                g2fa.oath_totp(secret, counter).map(Value::String)
            }
        }
        "oath_truncate" => {
            let hash = decode_hex(required_str(&case["hash_hex"])?)?;
            g2fa.oath_truncate(&hash).map(Value::String)
        }
        "to_base32" => {
            let encoded = if let Some(hex) = case.get("input_hex").and_then(Value::as_str) {
                let bytes = decode_hex(hex)?;
                g2fa.to_base32(&bytes)
            } else {
                g2fa.to_base32(required_str(&case["input"])?.as_bytes())
            };
            Ok(Value::String(encoded))
        }
        "base32_decode" => g2fa
            .base32_decode(required_str(&case["secret"])?)
            .map(|bytes| Value::String(encode_hex(&bytes))),
        "remove_invalid_chars" => Ok(Value::String(
            g2fa.remove_invalid_chars(required_str(&case["input"])?),
        )),
        "verify_key" => {
            let secret = required_str(&case["secret"])?;
            let code = required_str(&case["code"])?;
            let call_window = case.get("call_window").and_then(Value::as_u64);
            let counter = if let Some(unix_secs) = case.get("unix_secs").and_then(Value::as_u64) {
                g2fa.get_timestamp(unix_secs)
            } else {
                case["counter"].as_u64().ok_or("missing counter")?
            };
            g2fa.verify_at_counter(secret, code, call_window, counter, None)
                .map(|matched| Value::Bool(matched.is_some()))
        }
        "verify" => {
            let secret = required_str(&case["secret"])?;
            let code = required_str(&case["code"])?;
            let call_window = case.get("call_window").and_then(Value::as_u64);
            let counter = case["counter"].as_u64().ok_or("missing counter")?;
            g2fa.verify_at_counter(secret, code, call_window, counter, None)
                .map(|matched| Value::Bool(matched.is_some()))
        }
        "verify_key_newer" => {
            let secret = required_str(&case["secret"])?;
            let code = required_str(&case["code"])?;
            let call_window = case.get("call_window").and_then(Value::as_u64);
            let old_timestamp = case.get("old_timestamp").and_then(Value::as_u64);
            let counter = if let Some(unix_secs) = case.get("unix_secs").and_then(Value::as_u64) {
                g2fa.get_timestamp(unix_secs)
            } else {
                case["counter"].as_u64().ok_or("missing counter")?
            };
            g2fa.verify_at_counter(secret, code, call_window, counter, old_timestamp)
                .map(|matched| match matched {
                    Some(ts) => json!(ts),
                    None => Value::Bool(false),
                })
        }
        "get_qr_code_url" => g2fa
            .get_qr_code_url(
                required_str(&case["company"])?,
                required_str(&case["holder"])?,
                required_str(&case["secret"])?,
            )
            .map(Value::String),
        "set_algorithm" => {
            let alg = required_str(&case["set_algorithm"])?;
            g2fa.set_algorithm_str(alg)
                .map(|engine| Value::String(engine.algorithm().as_str().to_owned()))
        }
        other => return Err(format!("unknown fn: {other}").into()),
    };

    match result {
        Ok(value) => Ok(value),
        Err(err) => Ok(error_to_json(err)),
    }
}
