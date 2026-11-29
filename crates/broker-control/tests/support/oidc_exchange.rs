//! Genuinely admitted P2a → password → LOCAL completion → P2b code for P3 fixtures.
use crate::support::{self, Fixture, deadline, n};
use broker_control::{
    BrokerAccessIssuer, BrokerAccessVerifier, ConnectionLimits, Control, Credentials, DbConfig,
    DeviceAuthorizationPolicy, Endpoint, LocalLogin, LocalPasswordEngine, Oidc,
    OidcAuthorizationCode, OidcAuthorizationInput, OidcTokenExchangePolicy, UpstreamBearerVerifier,
};
use broker_security::{CredentialDigester, DigestLimits, LocalPasswordHasher};
use sqlx_core::{connection::Connection, executor::Executor};
use sqlx_postgres::PgConnection;
use std::{
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const PEPPER: &str = "native-code-fixture-pepper-32-bytes";
#[allow(unused_imports, reason = "each contract uses a different subset")]
pub use broker_test_support::oidc::{
    AUDIENCE, ISSUER, RESOURCE, VERIFIER, authorization as policy, issue_code, request,
};
pub const PASSWORD: &str = "native P3 fixture-only password";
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
pub fn config(f: &Fixture) -> DbConfig {
    config_at(f, f.port)
}
pub fn config_at(f: &Fixture, port: u16) -> DbConfig {
    DbConfig::postgres(
        Endpoint {
            host: "127.0.0.1".into(),
            port: NonZeroU16::new(port).unwrap(),
            database: "postgres".into(),
        },
        Credentials::new(
            "exchange_owner".into(),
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
/// An OpenID Provider over `store`, signing with `key`, trusting `native` and `upstream`.
pub fn provider(
    store: &Control,
    key: &[u8],
    native: Option<Arc<BrokerAccessVerifier>>,
    upstream: Option<Arc<UpstreamBearerVerifier>>,
) -> Control {
    let control = match native {
        Some(native) => store.clone().with_native(native),
        None => store.clone(),
    };
    control
        .with_upstream(upstream)
        .with_oidc(Oidc {
            authorization: policy(),
            tokens: OidcTokenExchangePolicy::new(
                Duration::from_secs(600),
                Duration::from_secs(86400),
            )
            .unwrap(),
            issuer: BrokerAccessIssuer::new(ISSUER, AUDIENCE, "fixture-key", key).unwrap(),
            device: Some(
                DeviceAuthorizationPolicy::new(
                    Duration::from_secs(600),
                    Duration::from_secs(5),
                    Duration::from_secs(600),
                )
                .unwrap(),
            ),
        })
        .unwrap()
}
pub struct OidcFixture {
    pub fixture: Fixture,
    pub store: Arc<Control>,
    pub admin: PgConnection,
    /// The provider over `store`; it creates and completes authorization requests.
    pub control: Arc<Control>,
    #[allow(
        dead_code,
        reason = "device consumers build an MFA login over the same engine"
    )]
    pub engine: Arc<LocalPasswordEngine>,
    /// Local sign-in without MFA over `engine`.
    pub login: Arc<LocalLogin>,
}
impl OidcFixture {
    pub async fn new() -> Self {
        let fixture = Fixture::new(true).await;
        let mut admin = fixture.connection().await;
        admin.execute("CREATE ROLE exchange_owner LOGIN NOSUPERUSER PASSWORD 'ephemeral-owner'; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION exchange_owner; GRANT CONNECT,TEMP ON DATABASE postgres TO exchange_owner").await.unwrap();
        let store = Arc::new(Control::open(config(&fixture), digester()).await.unwrap());
        let ordinary: bool = sqlx_core::query_scalar::query_scalar(
            "SELECT NOT rolsuper FROM pg_roles WHERE rolname='exchange_owner'",
        )
        .fetch_one(&mut admin)
        .await
        .unwrap();
        assert!(ordinary);
        let engine = Arc::new(
            LocalPasswordEngine::new(
                LocalPasswordHasher::new(Zeroizing::new(vec![29; 32].into_boxed_slice())).unwrap(),
                n(1),
                deadline(),
            )
            .await
            .unwrap(),
        );
        let hash = engine.hash(PASSWORD, deadline()).await.unwrap();
        // Seeded through the database layer, so the journey below is the same on every backend.
        let mut tx = store.db().write(deadline()).await.unwrap();
        tx.exec(broker_test_support::oidc::sql("INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES('alice','alice-subject','human',$1,'Alice','alice@example.invalid','org','[\"engineering\"]',1,0,1,$2,$2)"), &[hash.as_str().into(), micros().into()]).await.unwrap();
        tx.exec(broker_test_support::oidc::sql("INSERT INTO oauth_dynamic_clients(client_id,client_name,redirect_uris_json,scopes_json,application_type,created_at) VALUES('web-client','Client','[\"https://client.example/cb\"]','[\"openid\",\"offline_access\"]','web',$1)"), &[micros().into()]).await.unwrap();
        tx.commit().await.unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .unwrap()
            .serialize_der();
        Self {
            control: Arc::new(provider(&store, &key, None, None)),
            fixture,
            store,
            admin,
            login: broker_test_support::control::local_login_with(engine.clone(), false),
            engine,
        }
    }
    /// A provider over the store that trusts `verifier` for access tokens and ID hints.
    #[allow(
        dead_code,
        reason = "only the lifecycle contracts verify tokens directly"
    )]
    pub fn verifying(&self, verifier: BrokerAccessVerifier) -> Control {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .unwrap()
            .serialize_der();
        provider(&self.store, &key, Some(Arc::new(verifier)), None)
    }
    pub async fn code(&self, dynamic: bool, offline: bool) -> OidcAuthorizationCode {
        self.code_for("alice", dynamic, offline).await
    }
    pub async fn code_for(
        &self,
        username: &str,
        dynamic: bool,
        offline: bool,
    ) -> OidcAuthorizationCode {
        let input = request(dynamic, offline);
        let input = OidcAuthorizationInput {
            client_id: if dynamic {
                "web-client"
            } else {
                input.client_id
            },
            ..input
        };
        issue_code(&self.control, &self.login, input, username, PASSWORD).await
    }
    pub async fn token_count(&mut self) -> i64 {
        sqlx_core::query_scalar::query_scalar("SELECT count(*) FROM public.local_tokens")
            .fetch_one(&mut self.admin)
            .await
            .unwrap()
    }
    pub async fn close(self) {
        self.store.close().await.unwrap();
        self.admin.close().await.unwrap();
        self.fixture.shutdown().unwrap();
    }
}
