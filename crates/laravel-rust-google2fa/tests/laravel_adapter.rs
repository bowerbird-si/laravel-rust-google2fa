//! Integration tests for `Google2FaServiceProvider`, `Authenticator`, and HTTP middleware on
//! `laravel-rust` 0.2.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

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
    HasTwoFactorSecret, LaravelSessionStore, MemorySessionStore, NoopSessionStore, OtpStatus,
    SESSION_AUTH_BINDING, SESSION_AUTH_PASSED, SESSION_AUTH_TIME, SESSION_OTP_TIMESTAMP, TwoFactorSession,
};

const SECRET: &str = "ADUMJO5634NPDEKW";
const SECOND_SECRET: &str = "GEZDGNBVGY3TQOJQ";
const NOW: u64 = 786_402_000; // counter = 26_213_400

/// Picks a 6-digit candidate guaranteed not to match `secret` anywhere near the current clock.
fn guaranteed_wrong_otp(service: &Google2FaService, secret: &str) -> Result<&'static str, Google2FaError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for candidate in [
        "000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777",
    ] {
        if !service
            .google2fa()
            .verify_key_with_window(secret, candidate, 3, now)?
        {
            return Ok(candidate);
        }
    }
    unreachable!("eight distinct 6-digit codes cannot all collide with a 7-step window")
}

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

        assert!(!auth.is_authenticated("user-1", Some(SECRET), None, NOW)?);
        assert_eq!(auth.check_otp("user-1", SECRET, Some(""), NOW)?, OtpStatus::Empty);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("000000"), NOW)?,
            OtpStatus::Invalid
        );
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
        assert!(auth.is_authenticated("user-1", Some(SECRET), None, NOW + 30)?);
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
        assert!(!auth.is_authenticated("user-1", Some(SECRET), None, NOW + 30 + 180)?);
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
    assert_eq!(
        auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
        OtpStatus::Valid
    );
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
    assert!(auth.is_authenticated("user-1", Some(SECRET), Some("512396"), NOW)?);
    // Stateless does NOT persist to session, so a follow-up request without an OTP fails.
    assert!(!auth.is_authenticated("user-1", Some(SECRET), None, NOW)?);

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

    // Remember-me helper in stateful mode binds to (subject, secret).
    auth.set_stateless(false);
    assert!(auth.login_via_remember(true, "user-1", Some(SECRET), NOW)?);
    assert!(auth.two_factor_auth_still_valid("user-1", SECRET, NOW)?);
    // A different subject sharing the exact same secret must NOT inherit the approval.
    assert!(!auth.two_factor_auth_still_valid("user-2", SECRET, NOW)?);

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
                route
                    .get("/home", |auth: laravel::auth::Auth<TestUser>| async move {
                        let suffix = match auth.user().await? {
                            Some(user) => format!("user:{}", user.id),
                            None => "guest".to_owned(),
                        };
                        Ok::<_, laravel::Error>(format!("we are home ({suffix})"))
                    })
                    .middleware(Google2FaMiddleware::<TestUser>::new().on_challenge(|ctx| {
                        Response::new(format!("challenge:{}:{}", ctx.status.as_u16(), ctx.message))
                            .with_status(ctx.status)
                    }));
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

    // Wrong OTP gets 422 with wrong_otp message (chosen to never collide with the live window).
    let service = app.resolve::<Google2FaService>().await;
    let wrong_otp = guaranteed_wrong_otp(&service, SECRET)?;
    let wrong = app
        .post("/verify")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "one_time_password": wrong_otp }))
        .await;
    wrong.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    wrong.assert_see("The 'One Time Password' typed was wrong.");

    // Valid live OTP passes and unlocks subsequent GET /home via session cookie.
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
fn authenticator_expires_session_without_auth_time_when_lifetime_is_set() -> Result<(), Google2FaError> {
    let service = Google2FaService::new(Google2FaConfig::new().with_lifetime(5));
    let mut session = MemorySessionStore::new();
    session.put_bool(&format!("google2fa.{SESSION_AUTH_PASSED}"), true);

    {
        let mut auth = Authenticator::boot(&service, &mut session);
        // `auth_passed` without `auth_time` (or binding) cannot prove freshness: fail closed and log out.
        assert!(!auth.two_factor_auth_still_valid("user-1", SECRET, NOW)?);
        assert!(!auth.can_pass_without_checking_otp("user-1", Some(SECRET), NOW)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );

    // A clock rollback larger than `lifetime` expires the session and logs it out (matching PHP's
    // absolute minute difference so a rollback cannot extend a finite lifetime).
    let mut auth = Authenticator::boot(&service, &mut session);
    auth.login("user-1", SECRET, NOW)?;
    assert!(auth.two_factor_auth_still_valid("user-1", SECRET, NOW - 60)?);
    assert!(!auth.two_factor_auth_still_valid("user-1", SECRET, NOW - 3_600)?);
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );
    Ok(())
}

/// Shared mutable user store used to test account switching, secret rotation, and malformed
/// secrets after a successful 2FA login in the same session.
#[derive(Clone, Default)]
struct MutableUsers {
    users: Arc<RwLock<BTreeMap<u64, TestUser>>>,
}

impl MutableUsers {
    fn new(initial: impl IntoIterator<Item = TestUser>) -> Self {
        let mut map = BTreeMap::new();
        for user in initial {
            map.insert(user.id, user);
        }
        Self {
            users: Arc::new(RwLock::new(map)),
        }
    }

    fn set_secret(&self, id: u64, secret: Option<String>) {
        if let Ok(mut guard) = self.users.write()
            && let Some(user) = guard.get_mut(&id)
        {
            user.secret = secret;
        }
    }

    fn get(&self, id: u64) -> Option<TestUser> {
        self.users.read().ok().and_then(|g| g.get(&id).cloned())
    }
}

impl UserProvider for MutableUsers {
    type User = TestUser;

    async fn find(&self, id: &u64) -> laravel::Result<Option<TestUser>> {
        Ok(self.get(*id))
    }

    async fn find_for_login(&self, _identifier: &str) -> laravel::Result<Option<TestUser>> {
        Ok(self.get(1))
    }

    async fn update_password(&self, _user: &TestUser, _hash: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _user: &TestUser, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

struct MutableUsersProvider(MutableUsers);

impl ServiceProvider for MutableUsersProvider {
    fn register(&self, app: &mut Registrar) {
        let users = self.0.clone();
        app.singleton(move |_| {
            let users = users.clone();
            async move { Ok(users) }
        });
    }
}

fn build_mutable_http_app(users: MutableUsers, config: Google2FaConfig) -> Application {
    let route_users = users.clone();
    Application::configure()
        .with_providers(move |providers| {
            providers.add(Google2FaServiceProvider);
            providers.add(MutableUsersProvider(users.clone()));
        })
        .with_config(move |cfg, _| {
            cfg.app.key = Some("base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned());
            cfg.set(config.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<MutableUsers>();
        })
        .with_routing(move |routing, _| {
            let route_users = route_users.clone();
            routing.web(move |route: &mut Router| {
                let u1 = route_users.clone();
                route.post("/login/1", move |auth: laravel::auth::Auth<TestUser>| {
                    let u1 = u1.clone();
                    async move {
                        let user = u1.get(1).ok_or_else(|| laravel::Error::msg("missing user 1"))?;
                        auth.login(&user).await?;
                        Ok::<_, laravel::Error>("logged-in-1")
                    }
                });
                let u2 = route_users.clone();
                route.post("/login/2", move |auth: laravel::auth::Auth<TestUser>| {
                    let u2 = u2.clone();
                    async move {
                        let user = u2.get(2).ok_or_else(|| laravel::Error::msg("missing user 2"))?;
                        auth.login(&user).await?;
                        Ok::<_, laravel::Error>("logged-in-2")
                    }
                });
                route.post("/drop-auth", |session: laravel::session::Session| async move {
                    // Simulate clearing the auth user in-place while retaining the session cookie
                    // (guest transition without full session invalidation).
                    session.forget("_auth.web");
                    "guest-now"
                });
                route.get(
                    "/has-g2fa-session",
                    |session: laravel::session::Session| async move {
                        if session.has(&format!("google2fa.{SESSION_AUTH_PASSED}")) {
                            "has-g2fa:true"
                        } else {
                            "has-g2fa:false"
                        }
                    },
                );
                let ur = route_users.clone();
                route.post(
                    "/remember/1",
                    move |auth: laravel::auth::Auth<TestUser>, session: laravel::session::Session| {
                        let ur = ur.clone();
                        async move {
                            let user = ur.get(1).ok_or_else(|| laravel::Error::msg("missing user 1"))?;
                            auth.login(&user).await?;
                            let service = laravel::resolve::<Google2FaService>().await?;
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs());
                            let mut store = LaravelSessionStore::new(&session);
                            let mut g2fa_auth = Authenticator::boot(&service, &mut store);
                            g2fa_auth.login_via_remember_user(true, &user, now)?;
                            Ok::<_, laravel::Error>("remembered-1")
                        }
                    },
                );
                route
                    .get("/home", |auth: laravel::auth::Auth<TestUser>| async move {
                        let suffix = match auth.user().await? {
                            Some(user) => format!("user:{}", user.id),
                            None => "guest".to_owned(),
                        };
                        Ok::<_, laravel::Error>(format!("we are home ({suffix})"))
                    })
                    .middleware(Google2FaMiddleware::<TestUser>::new().on_challenge(|ctx| {
                        Response::new(format!("challenge:{}:{}", ctx.status.as_u16(), ctx.message))
                            .with_status(ctx.status)
                    }));
                route
                    .post("/verify", || async { "google2fa passed" })
                    .middleware(Google2FaMiddleware::<TestUser>::new());
            });
        })
        .create()
}

#[tokio::test]
async fn middleware_invalidates_approval_on_account_switch_rotation_and_malformed_secret()
-> Result<(), Google2FaError> {
    let users = MutableUsers::new([
        TestUser {
            id: 1,
            secret: Some(SECRET.to_owned()),
        },
        TestUser {
            id: 2,
            secret: Some(SECRET.to_owned()),
        },
    ]);
    let app = build_mutable_http_app(users.clone(), Google2FaConfig::new());
    let service = app.resolve::<Google2FaService>().await;

    // 1. User 1 signs in and completes 2FA.
    let login1 = app.post("/login/1").await;
    login1.assert_ok();
    let otp1 = service.get_current_otp(SECRET)?;
    let verified1 = app
        .post("/verify")
        .with_cookies_from(&login1)
        .json(serde_json::json!({ "one_time_password": otp1 }))
        .await;
    verified1.assert_ok();
    app.get("/home")
        .with_cookies_from(&verified1)
        .await
        .assert_see("we are home");

    // 2. Account switch in the same session: even with the same secret, User 2 must NOT inherit
    //    User 1's cached 2FA approval (and stale approval is cleared).
    let login2 = app.post("/login/2").with_cookies_from(&verified1).await;
    login2.assert_ok();
    let switched_home = app.get("/home").with_cookies_from(&login2).await;
    switched_home.assert_ok();
    switched_home.assert_see("challenge:200:");

    // Complete 2FA as User 2 so User 2 now has an active bound session.
    let otp2 = service.get_current_otp(SECRET)?;
    let verified2 = app
        .post("/verify")
        .with_cookies_from(&switched_home)
        .json(serde_json::json!({ "one_time_password": otp2 }))
        .await;
    verified2.assert_ok();
    app.get("/home")
        .with_cookies_from(&verified2)
        .await
        .assert_see("we are home");

    // 3. Secret rotation after login: rotating User 2's secret invalidates the cached approval.
    users.set_secret(2, Some(SECOND_SECRET.to_owned()));
    let rotated_home = app.get("/home").with_cookies_from(&verified2).await;
    rotated_home.assert_ok();
    rotated_home.assert_see("challenge:200:");

    // Re-verify with the new secret.
    let new_otp = service.get_current_otp(SECOND_SECRET)?;
    let verified_rotated = app
        .post("/verify")
        .with_cookies_from(&rotated_home)
        .json(serde_json::json!({ "one_time_password": new_otp }))
        .await;
    verified_rotated.assert_ok();
    app.get("/home")
        .with_cookies_from(&verified_rotated)
        .await
        .assert_see("we are home");

    // 4. Malformed secret after login: fails closed AND clears the cached approval so restoring
    //    the previous secret later still requires a fresh OTP.
    users.set_secret(2, Some("corrupted-secret!".to_owned()));
    let malformed = app.get("/home").with_cookies_from(&verified_rotated).await;
    assert_ne!(malformed.status(), StatusCode::OK);
    assert!(!malformed.text().contains("we are home"));
    assert!(!malformed.text().contains("corrupted-secret!"));

    users.set_secret(2, Some(SECOND_SECRET.to_owned()));
    let after_restore = app.get("/home").with_cookies_from(&malformed).await;
    after_restore.assert_ok();
    after_restore.assert_see("challenge:200:");

    // 5. Removing a secret (unenrolling) clears the cached approval so restoring the same secret
    //    later does NOT silently revive the old approval.
    let otp_before_remove = service.get_current_otp(SECOND_SECRET)?;
    let verified_before_remove = app
        .post("/verify")
        .with_cookies_from(&after_restore)
        .json(serde_json::json!({ "one_time_password": otp_before_remove }))
        .await;
    verified_before_remove.assert_ok();
    app.get("/home")
        .with_cookies_from(&verified_before_remove)
        .await
        .assert_see("we are home");

    users.set_secret(2, None);
    let unenrolled_home = app.get("/home").with_cookies_from(&verified_before_remove).await;
    unenrolled_home.assert_ok();
    unenrolled_home.assert_see("we are home");

    users.set_secret(2, Some(SECOND_SECRET.to_owned()));
    let reenrolled_home = app.get("/home").with_cookies_from(&unenrolled_home).await;
    reenrolled_home.assert_ok();
    reenrolled_home.assert_see("challenge:200:");

    // 6. Guest transition in the same session clears stale 2FA approval so logging back in as the
    //    same user requires a fresh OTP.
    let remembered = app.post("/remember/1").await;
    remembered.assert_ok();
    app.get("/home")
        .with_cookies_from(&remembered)
        .await
        .assert_see("we are home");
    let dropped = app.post("/drop-auth").with_cookies_from(&remembered).await;
    dropped.assert_ok();
    // Guest request passes through AND clears stale 2FA approval.
    let guest_home = app.get("/home").with_cookies_from(&dropped).await;
    guest_home.assert_ok();
    guest_home.assert_see("we are home (guest)");
    // Re-authenticating as User 1 in that session must challenge again.
    let relogin1 = app.post("/login/1").with_cookies_from(&guest_home).await;
    relogin1.assert_ok();
    app.get("/home")
        .with_cookies_from(&relogin1)
        .await
        .assert_see("challenge:200:");

    // 7. Remember-me login via `login_via_remember_user` uses the exact same subject binding as
    //    `Google2FaMiddleware`, unlocking protected routes for User 1 but not User 2.
    let remembered_again = app.post("/remember/1").await;
    remembered_again.assert_ok();
    app.get("/home")
        .with_cookies_from(&remembered_again)
        .await
        .assert_see("we are home");
    let switch_after_remember = app.post("/login/2").with_cookies_from(&remembered_again).await;
    switch_after_remember.assert_ok();
    app.get("/home")
        .with_cookies_from(&switch_after_remember)
        .await
        .assert_see("challenge:200:");

    // 8. Even when 2FA is disabled, guest and unenrolled HTTP requests still clear stale
    //    session approval so re-enabling 2FA later cannot revive an old approval.
    let disabled_users = MutableUsers::new([TestUser {
        id: 1,
        secret: Some(SECRET.to_owned()),
    }]);
    let disabled_app =
        build_mutable_http_app(disabled_users.clone(), Google2FaConfig::new().with_enabled(false));
    let seeded_guest = disabled_app.post("/remember/1").await;
    seeded_guest.assert_ok();
    disabled_app
        .get("/has-g2fa-session")
        .with_cookies_from(&seeded_guest)
        .await
        .assert_see("has-g2fa:true");
    let dropped_disabled = disabled_app
        .post("/drop-auth")
        .with_cookies_from(&seeded_guest)
        .await;
    dropped_disabled.assert_ok();
    let guest_disabled = disabled_app
        .get("/home")
        .with_cookies_from(&dropped_disabled)
        .await;
    guest_disabled.assert_see("we are home (guest)");
    disabled_app
        .get("/has-g2fa-session")
        .with_cookies_from(&guest_disabled)
        .await
        .assert_see("has-g2fa:false");

    let seeded_unenrolled = disabled_app.post("/remember/1").await;
    seeded_unenrolled.assert_ok();
    disabled_users.set_secret(1, None);
    let unenrolled_disabled = disabled_app
        .get("/home")
        .with_cookies_from(&seeded_unenrolled)
        .await;
    unenrolled_disabled.assert_see("we are home (user:1)");
    disabled_app
        .get("/has-g2fa-session")
        .with_cookies_from(&unenrolled_disabled)
        .await
        .assert_see("has-g2fa:false");

    Ok(())
}

#[test]
fn authenticator_clears_approval_on_secret_change_and_enforces_atomic_counter_advance()
-> Result<(), AuthenticatorError> {
    let service = Google2FaService::new(Google2FaConfig::new().with_forbid_old_passwords(true));
    let mut session = MemorySessionStore::new();

    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
        assert!(auth.is_authenticated("user-1", Some(SECRET), None, NOW)?);
    }
    assert!(
        session
            .get_str(&format!("google2fa.{SESSION_AUTH_BINDING}"))
            .is_some()
    );
    {
        let mut auth = Authenticator::boot(&service, &mut session);
        // Same secret for a different subject must clear approval and fail.
        assert!(!auth.is_authenticated("user-2", Some(SECRET), None, NOW)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );

    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
        // Rotating to another secret clears the stale approval and demands a fresh OTP.
        assert!(!auth.is_authenticated("user-1", Some(SECOND_SECRET), None, NOW)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );
    assert_eq!(
        session.get_str(&format!("google2fa.{SESSION_AUTH_BINDING}")),
        None
    );

    // Removing the secret clears the cached approval even when `via_remember = false` or 2FA is
    // temporarily disabled, so restoring the same secret requires OTP again.
    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
        assert!(!auth.login_via_remember(false, "user-1", None, NOW)?);
        assert!(!auth.is_authenticated("user-1", Some(SECRET), None, NOW)?);

        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("410272"), NOW)?,
            OtpStatus::Valid
        );
        assert!(auth.is_authenticated("user-1", None, None, NOW)?);
        assert!(!auth.is_authenticated("user-1", Some(SECRET), None, NOW)?);
    }

    // Even while 2FA is disabled, unenrolled checks clear any stale approval in the session.
    let disabled_service = Google2FaService::new(Google2FaConfig::new().with_enabled(false));
    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
    }
    {
        let mut disabled_auth = Authenticator::boot(&disabled_service, &mut session);
        assert!(disabled_auth.can_pass_without_checking_otp("user-1", None, NOW)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );
    {
        let mut auth = Authenticator::boot(&service, &mut session);
        assert_eq!(
            auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
            OtpStatus::Valid
        );
    }
    {
        let mut disabled_auth = Authenticator::boot(&disabled_service, &mut session);
        assert!(disabled_auth.is_authenticated("user-1", None, None, NOW)?);
    }
    assert_eq!(
        session.get_bool(&format!("google2fa.{SESSION_AUTH_PASSED}")),
        None
    );

    // Simulate a backing store where a concurrent request already advanced `otp_timestamp`
    // between read and write (`advance_u64_if_greater` returns false).
    struct RacedStore {
        inner: MemorySessionStore,
    }
    impl TwoFactorSession for RacedStore {
        fn get_bool(&self, key: &str) -> Option<bool> {
            self.inner.get_bool(key)
        }
        fn put_bool(&mut self, key: &str, value: bool) {
            self.inner.put_bool(key, value);
        }
        fn get_u64(&self, key: &str) -> Option<u64> {
            self.inner.get_u64(key)
        }
        fn put_u64(&mut self, key: &str, value: u64) {
            self.inner.put_u64(key, value);
        }
        fn get_str(&self, key: &str) -> Option<String> {
            self.inner.get_str(key)
        }
        fn put_str(&mut self, key: &str, value: &str) {
            self.inner.put_str(key, value);
        }
        fn advance_u64_if_greater(&mut self, _key: &str, _value: u64) -> bool {
            false
        }
        fn forget(&mut self, key: &str) {
            self.inner.forget(key);
        }
    }

    let mut raced = RacedStore {
        inner: MemorySessionStore::new(),
    };
    let mut auth = Authenticator::boot(&service, &mut raced);
    assert_eq!(
        auth.check_otp("user-1", SECRET, Some("512396"), NOW)?,
        OtpStatus::Invalid
    );
    assert!(!auth.two_factor_auth_still_valid("user-1", SECRET, NOW)?);
    Ok(())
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
