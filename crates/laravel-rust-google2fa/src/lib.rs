//! Rust port of pragmarx/google2fa-laravel: rust port of pragmarx/google2fa and pragmarx/google2fa-laravel: RFC 6238 TOTP two-factor authentication for Laravel for Rust.
//!
//! Upstream: <https://github.com/antonioribeiro/google2fa-laravel>
//!
//! ```
//! assert_eq!(laravel_rust_google2fa::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_google2fa::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
