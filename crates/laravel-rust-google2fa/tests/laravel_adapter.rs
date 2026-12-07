//! Integration tests for `Google2FaServiceProvider`, `Authenticator`, and HTTP middleware on
//! `laravel-rust` 0.2.

use std::sync::Arc;

use laravel::Application;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::config::Env;
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::hash::PasswordHash;
use laravel::http::{Response, StatusCode};
use laravel::routing::Router;
use laravel::testing::MakesHttpRequests;
use laravel_rust_google2fa::{
    Algorithm, Authenticator, AuthenticatorError, ErrorMessages, Google2FaConfig, Google2FaError,
    Google2FaMiddleware, Google2FaService, Google2FaServiceProvider, Google2FaStatelessMiddleware,
    HasTwoFactorSecret, MemorySessionStore, NoopSessionStore, OtpStatus, SESSION_AUTH_PASSED,
    SESSION_AUTH_TIME, SESSION_OTP_TIMESTAMP, TwoFactorSession,
};

const SECRET: &str = "ADUMJO5634NPDEKW";
const NOW: u64 = 786_402_000; // counter = 26_213_400

#[derive(Clone, Debug)]
struct TestUser {
    id: u64,
    secret: Option<String>,
}

impl Authenticatable for TestUser {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl HasTwoFactorSecret for TestUser {
    fn google2fa_secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }
}

#[derive(Clone)]
struct TestUsers {
    user: TestUser,
}

impl UserProvider for TestUsers {
    type User = TestUser;

    async fn find(&self, id: &u64) -> laravel::Result<Option<TestUser>> {
        Ok((*id == self.user.id).then(|| self.user.clone()))
    }

    async fn find_for_login(&self, _identifier: &str) -> laravel::Result<Option<TestUser>> {
        Ok(Some(self.user.clone()))
    }

    async fn update_password(&self, _user: &TestUser, _hash: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _user: &TestUser, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

struct TestUsersProvider(TestUsers);

impl ServiceProvider for TestUsersProvider {
    fn register(&self, app: &mut Registrar) {
        let users = self.0.clone();
        app.singleton(move |_| {
            let users = users.clone();
            async move { Ok(users) }
        });
    }
}

#[tokio::test]
async fn provider_respects_config_and_shares_singleton_service() -> Result<(), Google2FaError> {
    let custom = Google2FaConfig::new()
        .with_algorithm(Algorithm::Sha256)
        .with_window(2)?
        .with_forbid_old_passwords(true);

    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(Google2FaServiceProvider);
        })
        .with_config(move |config, _| {
            config.set(custom.clone());
        })
        .create();

    let first: Arc<Google2FaService> = app.resolve::<Google2FaService>().await.into();
    let second: Arc<Google2FaService> = app.resolve::<Google2FaService>().await.into();

    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.config().algorithm(), Algorithm::Sha256);
    assert_eq!(first.config().window(), 2);
    assert!(first.config().forbid_old_passwords());
    assert!(first.verify_key_at(SECRET, "758576", NOW)?);
    Ok(())
}

#[tokio::test]
async fn provider_seeds_default_config_from_env() {
    let mut env = Env::from_process();
    env.set(vec![
        ("OTP_ENABLED".to_owned(), "false".to_owned()),
        ("OTP_LIFETIME".to_owned(), "15".to_owned()),
        ("OTP_KEEP_ALIVE".to_owned(), "false".to_owned()),
        ("OTP_THROW_EXCEPTION".to_owned(), "false".to_owned()),
    ]);
    let cfg = Google2FaConfig::from_env(&env);
    assert!(!cfg.enabled());
    assert_eq!(cfg.lifetime(), 15);
    assert!(!cfg.keep_alive());
    assert!(!cfg.throw_exceptions());

    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(Google2FaServiceProvider);
        })
        .create();
    let service = app.resolve::<Google2FaService>().await;
    assert_eq!(service.config(), &Google2FaConfig::default());
}

#[test]
fn authenticator_login_logout_expiration_and_keep_alive() -> Result<(), AuthenticatorError> {
    let config = Google2FaConfig::new().with_lifetime(1).with_keep_alive(true);
    let service = Google2FaService::new(config);
    let mut session = MemorySessionStore::new();

    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert!(Authenticator::<MemorySessionStore>::is_activated(Some(SECRET)));
        assert!(!Authenticator::<MemorySessionStore>::is_activated(None));
        assert!(!Authenticator::<MemorySessionStore>::is_activated(Some("")));

        assert!(!auth.is_authenticated(Some(SECRET), None, NOW)?);
        assert_eq!(auth.check_otp(SECRET, Some(""), NOW)?, OtpStatus::Empty);
        assert_eq!(auth.check_otp(SECRET, Some("000000"), NOW)?, OtpStatus::Invalid);
        assert_eq!(auth.check_otp(SECRET, Some("512396"), NOW)?, OtpStatus::Valid);
        assert!(auth.is_authenticated(Some(SECRET), None, NOW + 30)?);
    }

    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        Some(true)
    );
    assert_eq!(
        session.get_u64(&format!("google2fa.{SESSION_AUTH_TIME}")),
        Some(NOW + 30)
    );

    // Advance 3 minutes (> 1 minute lifetime): expired and logged out.
    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert!(!auth.is_authenticated(Some(SECRET), None, NOW + 30 + 180)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );

    Ok(())
}

#[test]
fn authenticator_forbid_old_passwords_blocks_replay() -> Result<(), AuthenticatorError> {
    let config = Google2FaConfig::new()
        .with_window(2)?
        .with_forbid_old_passwords(true);
    let service = Google2FaService::new(config);
    let mut session = MemorySessionStore::new();

    let mut auth = Authenticator::boot(&service, &mut session);
    assert_eq!(auth.check_otp(SECRET, Some("512396"), NOW)?, OtpStatus::Valid);
    assert_eq!(auth.session_key(SESSION_OTP_TIMESTAMP), "google2fa.otp_timestamp");

    // Replaying the same counter fails; next time-step counter (`26_213_401` -> "410272") passes.
    assert_eq!(auth.verify_google2fa(SECRET, "512396", NOW)?, None);
    assert_eq!(auth.verify_google2fa(SECRET, "410272", NOW)?, Some(26_213_401));
    Ok(())
}

#[test]
fn authenticator_stateless_and_remember_and_error_messages() -> Result<(), AuthenticatorError> {
    let messages = ErrorMessages::new()
        .with_wrong_otp("WRONG OTP")
        .with_cannot_be_empty("EMPTY OTP")
        .with_unknown("UNKNOWN");
    let config = Google2FaConfig::new().with_error_messages(messages);
    let service = Google2FaService::new(config);

    let mut store = MemorySessionStore::new();
    let mut auth = Authenticator::boot_stateless(&service, &mut store);
    assert!(auth.is_stateless());
    assert!(auth.is_authenticated(Some(SECRET), Some("512396"), NOW)?);
    // Stateless does NOT persist to session, so a follow-up request without an OTP fails.
    assert!(!auth.is_authenticated(Some(SECRET), None, NOW)?);

    assert_eq!(
        Authenticator::<NoopSessionStore>::make_challenge_status(true, OtpStatus::Empty),
        StatusCode::OK
    );
    assert_eq!(
        Authenticator::<NoopSessionStore>::make_challenge_status(false, OtpStatus::Empty),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        Authenticator::<NoopSessionStore>::make_challenge_status(false, OtpStatus::Invalid),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        auth.error_message_for_status(StatusCode::UNPROCESSABLE_ENTITY),
        "WRONG OTP"
    );
    assert_eq!(
        auth.error_message_for_status(StatusCode::BAD_REQUEST),
        "EMPTY OTP"
    );
    assert_eq!(
        auth.error_message_for_status(StatusCode::INTERNAL_SERVER_ERROR),
        "UNKNOWN"
    );

    assert!(matches!(
        auth.require_one_time_password(Some("")),
        Err(AuthenticatorError::EmptyOneTimePassword(msg)) if msg == "EMPTY OTP"
    ));

    // Remember-me helper in stateful mode
    auth.set_stateless(false);
    auth.login_via_remember(true, Some(SECRET), NOW);
    assert!(auth.two_factor_auth_still_valid(NOW));

    Ok(())
}

fn build_http_app(user: TestUser, config: Google2FaConfig) -> Application {
    let users = TestUsers { user: user.clone() };
    let login_user = user;
    Application::configure()
        .with_providers(move |providers| {
            providers.add(Google2FaServiceProvider);
            providers.add(TestUsersProvider(users.clone()));
        })
        .with_config(move |cfg, _| {
            cfg.app.key = Some("base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned());
            cfg.set(config.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(move |routing, _| {
            let login_user = login_user.clone();
            routing.web(move |route: &mut Router| {
                let u = login_user.clone();
                route.post("/test-login", move |auth: laravel::auth::Auth<TestUser>| {
                    let u = u.clone();
                    async move {
                        auth.login(&u).await?;
                        Ok::<_, laravel::Error>("logged-in")
                    }
                });
                route.get("/home", || async { "we are home" }).middleware(
                    Google2FaMiddleware::<TestUser>::new().on_challenge(|ctx| {
                        Response::new(format!("challenge:{}:{}", ctx.status.as_u16(), ctx.message))
                            .with_status(ctx.status)
                    }),
                );
                route
                    .post("/verify", || async { "google2fa passed" })
                    .middleware(Google2FaMiddleware::<TestUser>::new());
                route
                    .post("/stateless", || async { "stateless passed" })
                    .middleware(Google2FaStatelessMiddleware::<TestUser>::new());
            });
        })
        .create()
}

#[tokio::test]
async fn middleware_enforces_2fa_and_persists_session() -> Result<(), Google2FaError> {
    let user = TestUser {
        id: 1,
        secret: Some(SECRET.to_owned()),
    };
    let app = build_http_app(user, Google2FaConfig::new());

    // Log user into Laravel session so subsequent requests carry the session cookie.
    let login = app.post("/test-login").await;
    login.assert_ok();

    // Unverified GET hits the challenge responder with HTTP 200.
    let challenge = app.get("/home").with_cookies_from(&login).await;
    challenge.assert_ok();
    challenge.assert_see("challenge:200:");

    // Empty JSON POST gets 400 with cannot_be_empty message.
    let empty = app
        .post("/verify")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "one_time_password": "" }))
        .await;
    empty.assert_status(StatusCode::BAD_REQUEST);
    empty.assert_see("One Time Password cannot be empty.");

    // Wrong OTP gets 422 with wrong_otp message.
    let wrong = app
        .post("/verify")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "one_time_password": "000000" }))
        .await;
    wrong.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    wrong.assert_see("The 'One Time Password' typed was wrong.");

    // Valid live OTP passes and unlocks subsequent GET /home via session cookie.
    let service = app.resolve::<Google2FaService>().await;
    let live_otp = service.get_current_otp(SECRET)?;
    let passed = app
        .post("/verify")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "one_time_password": live_otp }))
        .await;
    passed.assert_ok();
    passed.assert_see("google2fa passed");

    let home = app.get("/home").with_cookies_from(&passed).await;
    home.assert_ok();
    home.assert_see("we are home");

    // Stateless route still rejects requests without an OTP even when session is verified.
    let stateless_empty = app
        .post("/stateless")
        .with_cookies_from(&passed)
        .json(serde_json::json!({}))
        .await;
    stateless_empty.assert_status(StatusCode::BAD_REQUEST);

    let live_otp_again = service.get_current_otp(SECRET)?;
    let stateless_ok = app
        .post("/stateless")
        .with_cookies_from(&passed)
        .form([("one_time_password", live_otp_again.as_str())])
        .await;
    stateless_ok.assert_ok();
    stateless_ok.assert_see("stateless passed");

    Ok(())
}

#[tokio::test]
async fn middleware_bypasses_when_disabled_or_user_not_activated() {
    let no_secret_user = TestUser { id: 2, secret: None };
    let app = build_http_app(no_secret_user.clone(), Google2FaConfig::new());
    let home = app.get("/home").acting_as(&no_secret_user).await;
    home.assert_ok();
    home.assert_see("we are home");

    let active_user = TestUser {
        id: 3,
        secret: Some(SECRET.to_owned()),
    };
    let disabled_app = build_http_app(active_user.clone(), Google2FaConfig::new().with_enabled(false));
    let home = disabled_app.get("/home").acting_as(&active_user).await;
    home.assert_ok();
    home.assert_see("we are home");
}

#[test]
fn from_env_accepts_framework_booleans_and_reports_invalid_values() {
    let mut env = Env::from_process();
    env.set(vec![
        ("OTP_ENABLED".to_owned(), "(false)".to_owned()),
        ("OTP_KEEP_ALIVE".to_owned(), "off".to_owned()),
        ("OTP_THROW_EXCEPTION".to_owned(), "no".to_owned()),
    ]);
    let cfg = Google2FaConfig::from_env(&env);
    assert!(!cfg.enabled());
    assert!(!cfg.keep_alive());
    assert!(!cfg.throw_exceptions());
    assert!(env.validate().is_ok());

    // Unparseable values keep the fail-closed defaults and are reported by `Env::validate`.
    let mut env = Env::from_process();
    env.set(vec![
        ("OTP_ENABLED".to_owned(), "disabled".to_owned()),
        ("OTP_LIFETIME".to_owned(), "15m".to_owned()),
    ]);
    let cfg = Google2FaConfig::from_env(&env);
    assert!(cfg.enabled());
    assert_eq!(cfg.lifetime(), 0);
    assert!(env.validate().is_err());
}

#[test]
fn authenticator_expires_session_without_auth_time_when_lifetime_is_set() {
    let service = Google2FaService::new(Google2FaConfig::new().with_lifetime(5));
    let mut session = MemorySessionStore::new();
    session.put_bool(&format!("google2fa.{SESSION_AUTH_PASSED}"), true);

    {
        let mut auth = Authenticator::boot(&service, &mut session);
        // `auth_passed` without `auth_time` cannot prove freshness: fail closed and log out.
        assert!(!auth.two_factor_auth_still_valid(NOW));
        assert!(!auth.can_pass_without_checking_otp(Some(SECRET), NOW));
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );

    // A clock that moved backwards never counts as expired and never underflows.
    let mut auth = Authenticator::boot(&service, &mut session);
    auth.login(NOW);
    assert!(auth.two_factor_auth_still_valid(NOW - 3_600));
}

#[tokio::test]
async fn middleware_fails_closed_on_invalid_stored_secret() {
    let user = TestUser {
        id: 4,
        secret: Some("not-a-base32-secret!".to_owned()),
    };
    let app = build_http_app(user.clone(), Google2FaConfig::new());
    let response = app
        .post("/verify")
        .acting_as(&user)
        .json(serde_json::json!({ "one_time_password": "123456" }))
        .await;
    assert_ne!(response.status(), StatusCode::OK);
    assert!(!response.text().contains("google2fa passed"));
    assert!(!response.text().contains("not-a-base32-secret!"));
}

#[tokio::test]
async fn middleware_ignores_otp_in_query_string() -> Result<(), Google2FaError> {
    let user = TestUser {
        id: 5,
        secret: Some(SECRET.to_owned()),
    };
    let app = build_http_app(user.clone(), Google2FaConfig::new());
    let service = app.resolve::<Google2FaService>().await;
    let live_otp = service.get_current_otp(SECRET)?;
    let response = app
        .post(format!("/stateless?one_time_password={live_otp}"))
        .acting_as(&user)
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    Ok(())
}
