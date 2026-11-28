//! Genuine Argon2/LOCAL/SQL cookie fixture shared by SQL and actual server contracts.
use crate::support::{self, Fixture, deadline, n};
use broker_control::{
    AdminCookie, CompletedLocalLogin, ConnectionLimits, LocalAuthStep, LocalLogin,
    LocalPasswordEngine, PostgresConfig, PostgresControlStore, PostgresCredentials,
    PostgresEndpoint,
};
use broker_security::{CredentialDigester, DigestLimits, LocalAuthBinding, LocalPasswordHasher};
use sqlx_core::{connection::Connection, executor::Executor};
use sqlx_postgres::PgConnection;
use std::{
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
pub const PEPPER: &str = "native-cookie-fixture-pepper-32-bytes";
pub const PASSWORD: &str = "native cookie fixture-only password";
pub fn micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
        .try_into()
        .unwrap()
}
pub fn digester() -> CredentialDigester {
    CredentialDigester::new(
        Zeroizing::new(PEPPER.as_bytes().to_vec().into_boxed_slice()),
        DigestLimits::new(n(256), n(8192), n(256), n(512), n(256)).unwrap(),
    )
    .unwrap()
}
/// A newly issued admin cookie session.
pub struct IssuedCookie(pub AdminCookie);
impl IssuedCookie {
    pub fn secret(&self) -> &str {
        &self.0.secret
    }
}
pub fn config(f: &Fixture, port: u16) -> PostgresConfig {
    PostgresConfig::new(
        PostgresEndpoint {
            host: "127.0.0.1".into(),
            port: NonZeroU16::new(port).unwrap(),
            database: "postgres".into(),
        },
        PostgresCredentials::new(
            "admin_cookie_owner".into(),
            Zeroizing::new("ephemeral-owner".into()),
        ),
        f.ca.clone(),
        ConnectionLimits {
            text_bytes: n(256),
            ca_bytes: n(8192),
        },
        support::pool(2),
        support::limits(),
    )
    .unwrap()
}
pub struct CookieFixture {
    pub fixture: Fixture,
    pub store: Arc<PostgresControlStore>,
    pub engine: Arc<LocalPasswordEngine>,
    pub admin: PgConnection,
    pub digester: CredentialDigester,
    /// Local sign-in without MFA over `engine`.
    pub local: Arc<LocalLogin>,
}
impl CookieFixture {
    pub async fn new() -> Self {
        let fixture = Fixture::new(true).await;
        let mut admin = fixture.connection().await;
        admin.execute("CREATE ROLE admin_cookie_owner LOGIN NOSUPERUSER PASSWORD 'ephemeral-owner'; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION admin_cookie_owner; GRANT CONNECT,TEMP ON DATABASE postgres TO admin_cookie_owner").await.unwrap();
        let store = Arc::new(
            PostgresControlStore::open(config(&fixture, fixture.port), digester(), deadline())
                .await
                .unwrap(),
        );
        let ordinary: bool = sqlx_core::query_scalar::query_scalar(
            "SELECT NOT rolsuper FROM pg_roles WHERE rolname='admin_cookie_owner'",
        )
        .fetch_one(&mut admin)
        .await
        .unwrap();
        assert!(ordinary);
        let engine = Arc::new(
            LocalPasswordEngine::new(
                LocalPasswordHasher::new(Zeroizing::new(
                    PEPPER.as_bytes().to_vec().into_boxed_slice(),
                ))
                .unwrap(),
                n(1),
                deadline(),
            )
            .await
            .unwrap(),
        );
        let hash = engine.hash(PASSWORD, deadline()).await.unwrap();
        sqlx_core::query::query("INSERT INTO public.local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES('alice','alice-subject','human',$1,'Alice','alice@example.invalid','org','[\"engineering\"]',1,0,1,$2,$2)")
            .bind(hash.as_str()).bind(micros()).execute(&mut admin).await.unwrap();
        Self {
            fixture,
            store,
            admin,
            digester: digester(),
            local: broker_test_support::control::local_login_with(engine.clone(), false),
            engine,
        }
    }
    pub async fn login(&self, context: LocalAuthBinding<'_>) -> CompletedLocalLogin {
        match self
            .local
            .password(&self.store.control(None), "alice", PASSWORD, None, context)
            .await
            .unwrap()
        {
            LocalAuthStep::Complete(login) => login,
            _ => panic!("fixture must obtain actual LOCAL completion"),
        }
    }
    pub async fn cookie(&self) -> IssuedCookie {
        let login = self.login(LocalAuthBinding::AdminLogin).await;
        IssuedCookie(
            self.store
                .control(None)
                .issue_local_admin_cookie(&login, false, Duration::from_secs(8 * 3600))
                .await
                .unwrap(),
        )
    }
    pub async fn count(&mut self) -> i64 {
        sqlx_core::query_scalar::query_scalar("SELECT count(*) FROM public.admin_sessions")
            .fetch_one(&mut self.admin)
            .await
            .unwrap()
    }
    pub async fn close(self) {
        self.admin.close().await.unwrap();
        self.store.shutdown(deadline()).await.unwrap();
        self.fixture.shutdown().unwrap();
    }
}
