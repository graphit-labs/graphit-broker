//! The OpenID Provider on one backend: a control with OIDC settings, a local user `alice`
//! and a dynamic client, plus an in-process HTTP client for the route suites.
use crate::backend::{Backend, Harness};
pub use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
pub use broker_control::{
    BrokerAccessIssuer, BrowserOidcAuthorization, Control, DeviceAuthorizationPolicy, Error,
    LocalAuthStep, LocalLogin, LocalPasswordEngine, Oidc, OidcAuthorizationCode,
    OidcAuthorizationConfiguration, OidcAuthorizationInput, OidcAuthorizationLimits,
    OidcAuthorizationPolicy, OidcRefreshInput, OidcTokenExchangeInput, OidcTokenExchangePolicy,
    PreparedOidcLogin,
    db::{Db, Sql, Value as SqlValue},
};
pub use broker_security::{
    CredentialDigester, DigestLimits, LocalAuthBinding, LocalPasswordHasher, TokenKind,
};
pub use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
pub use rusqlite::{Connection, params};
pub use serde_json::{Value, json};
pub use sha2::{Digest, Sha512};
pub use std::{
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub use zeroize::Zeroizing;
pub const PASSWORD: &str = "synthetic native SQLite OIDC password";
pub const ISSUER: &str = "https://broker.example";
pub const AUDIENCE: &str = "graphit-broker";
pub const RESOURCE: &str = "https://broker.example/v1";
pub const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
pub const DYNAMIC: &str = "-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaA";
const KID: &str = "sqlite-oidc-key";
pub fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
pub fn end() -> Instant {
    Instant::now() + Duration::from_secs(60)
}
pub fn utc() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
        .try_into()
        .unwrap()
}
pub fn digester() -> CredentialDigester {
    CredentialDigester::new(
        Zeroizing::new(vec![41; 32].into_boxed_slice()),
        DigestLimits::new(n(256), n(8192), n(256), n(512), n(256)).unwrap(),
    )
    .unwrap()
}
/// The CLI client `graphit-cli`, dynamic registration on, one accepted resource.
pub fn authorization() -> OidcAuthorizationPolicy {
    authorization_with(true, 8192, 8192)
}
pub fn authorization_with(
    dynamic: bool,
    json: usize,
    parameters: usize,
) -> OidcAuthorizationPolicy {
    OidcAuthorizationPolicy::new(
        OidcAuthorizationConfiguration {
            cli_client_id: "graphit-cli".into(),
            cli_redirect_path: "/oauth/callback".into(),
            api_audience: AUDIENCE.into(),
            accepted_resources: vec![RESOURCE.into()],
            dynamic_registration: dynamic,
            authorization_ttl: Duration::from_secs(60),
        },
        OidcAuthorizationLimits::new(n(json), n(parameters)).unwrap(),
    )
    .unwrap()
}
pub fn request(dynamic: bool, offline: bool) -> OidcAuthorizationInput<'static> {
    OidcAuthorizationInput {
        client_id: if dynamic { DYNAMIC } else { "graphit-cli" },
        redirect_uri: if dynamic {
            "https://client.example/cb"
        } else {
            "http://localhost:49152/oauth/callback"
        },
        response_type: "code",
        scope: if offline {
            "openid profile email offline_access"
        } else {
            "openid profile email"
        },
        state: "literal-state",
        nonce: "literal-nonce",
        code_challenge: "RqIZl4LIgn8KxW9QO-nTnv7pf0CnNrksx9fF-CXP2FE",
        code_challenge_method: "S256",
        response_mode: Some("query"),
        resources: if dynamic { &[RESOURCE] } else { &[] },
        prompts: &[],
    }
}
pub fn claims(issuer: &BrokerAccessIssuer, raw: &str, audience: &str) -> Value {
    let mut v = Validation::new(Algorithm::EdDSA);
    v.leeway = 0;
    v.set_audience(&[audience]);
    v.set_issuer(&[ISSUER]);
    decode::<Value>(
        raw,
        &DecodingKey::from_jwk(&issuer.jwks().keys[0]).unwrap(),
        &v,
    )
    .unwrap()
    .claims
}
pub fn exchange(raw: &str, dynamic: bool) -> OidcTokenExchangeInput<'_> {
    OidcTokenExchangeInput {
        grant_type: Some("authorization_code"),
        client_id: Some(if dynamic { DYNAMIC } else { "graphit-cli" }),
        code: Some(raw),
        redirect_uri: Some(if dynamic {
            "https://client.example/cb"
        } else {
            "http://localhost:49152/oauth/callback"
        }),
        code_verifier: Some(VERIFIER),
        resource: dynamic.then_some(RESOURCE),
        authorization: None,
    }
}
pub fn refresh(raw: &str, dynamic: bool) -> OidcRefreshInput<'_> {
    OidcRefreshInput {
        grant_type: Some("refresh_token"),
        client_id: Some(if dynamic { DYNAMIC } else { "graphit-cli" }),
        refresh_token: Some(raw),
        scope: None,
        resource: dynamic.then_some(RESOURCE),
        authorization: None,
    }
}
/// A statement built at run time; leaked so it lives as long as its cached rewrite.
pub fn sql(text: &str) -> &'static Sql {
    Box::leak(Box::new(Sql::new(Box::leak(
        text.to_owned().into_boxed_str(),
    ))))
}
/// The settings of the fixture's provider: 10-minute access, 1-day refresh, device grant on.
pub struct Settings {
    pub authorization: OidcAuthorizationPolicy,
    pub access: Duration,
    pub refresh: Duration,
    /// Offer the device grant (10-minute codes, 5-second polls).
    pub device: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            authorization: authorization(),
            access: Duration::from_secs(600),
            refresh: Duration::from_secs(86400),
            device: true,
        }
    }
}

fn verifier(issuer: &BrokerAccessIssuer) -> Arc<broker_control::BrokerAccessVerifier> {
    Arc::new(
        broker_control::BrokerAccessVerifier::new(ISSUER, AUDIENCE, None, issuer.jwks(), n(8192))
            .unwrap(),
    )
}
/// A control over `db` serving the provider signed with `key`.
fn provider(
    db: &Db,
    key: &[u8],
    settings: Settings,
    upstream: Option<Arc<broker_control::UpstreamBearerVerifier>>,
) -> Control {
    let issuer = BrokerAccessIssuer::new(ISSUER, AUDIENCE, KID, key).unwrap();
    Control::new(
        db.clone(),
        Arc::new(digester()),
        Some(verifier(&issuer)),
        Duration::from_secs(30),
    )
    .with_upstream(upstream)
    .with_oidc(Oidc {
        authorization: settings.authorization,
        tokens: OidcTokenExchangePolicy::new(settings.access, settings.refresh).unwrap(),
        issuer,
        device: settings.device.then(|| {
            DeviceAuthorizationPolicy::new(
                Duration::from_secs(600),
                Duration::from_secs(5),
                Duration::from_secs(600),
            )
            .unwrap()
        }),
    })
    .unwrap()
}

/// Creates the authorization request `input`, signs `user` in locally with `password` (no
/// MFA) and completes the request: the code a browser carries back to the client.
pub async fn issue_code(
    provider: &Control,
    login: &LocalLogin,
    input: OidcAuthorizationInput<'_>,
    user: &str,
    password: &str,
) -> OidcAuthorizationCode {
    let pending = provider.create_oidc_authorization(input).await.unwrap();
    let LocalAuthStep::Complete(completed) = login
        .password(
            provider,
            user,
            password,
            None,
            LocalAuthBinding::OauthAuthorize(pending.request().as_bytes()),
        )
        .await
        .unwrap()
    else {
        panic!("genuine LOCAL completion required")
    };
    provider
        .complete_oidc_authorization(
            pending.request(),
            PreparedOidcLogin::try_from(completed).unwrap(),
        )
        .await
        .unwrap()
}

/// `control` serving `authorization`, signing with a throwaway key: for suites that create
/// and complete authorization requests against a server's database.
pub fn authorizations(control: Control, authorization: OidcAuthorizationPolicy) -> Control {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_der();
    let audience = authorization.api_audience().to_owned();
    control
        .with_oidc(Oidc {
            authorization,
            tokens: OidcTokenExchangePolicy::new(
                Duration::from_secs(600),
                Duration::from_secs(86400),
            )
            .unwrap(),
            issuer: BrokerAccessIssuer::new(ISSUER, &audience, KID, &key).unwrap(),
            device: None,
        })
        .unwrap()
}

pub struct Fixture {
    pub harness: Harness,
    pub db: Db,
    pub control: Arc<Control>,
    pub engine: Arc<LocalPasswordEngine>,
    /// A copy of the provider's signing key, for decoding issued tokens.
    pub issuer: BrokerAccessIssuer,
    key: Vec<u8>,
}
impl Fixture {
    /// SQLite, the default settings.
    pub async fn new() -> Self {
        Self::on(Backend::Sqlite).await
    }
    pub async fn on(backend: Backend) -> Self {
        Self::with(backend, Settings::default()).await
    }
    pub async fn with(backend: Backend, settings: Settings) -> Self {
        let harness = backend.start().await;
        let db = harness.open().await.unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .unwrap()
            .serialize_der();
        let engine = LocalPasswordEngine::new(
            LocalPasswordHasher::new(Zeroizing::new(vec![43; 32].into_boxed_slice())).unwrap(),
            n(1),
            end(),
        )
        .await
        .unwrap();
        let control = Arc::new(provider(&db, &key, settings, None));
        let f = Self {
            harness,
            db,
            control,
            engine: Arc::new(engine),
            issuer: BrokerAccessIssuer::new(ISSUER, AUDIENCE, KID, &key).unwrap(),
            key,
        };
        let hash = f.engine.hash(PASSWORD, end()).await.unwrap();
        f.exec("INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES('alice','alice-subject','human',$1,'Alice','alice@example.invalid','org','[\"engineering\",\" engineering \",\"\"]',1,0,1,$2,$2)", &[hash.as_str().into(), utc().into()]).await;
        f.exec("INSERT INTO oauth_dynamic_clients(client_id,client_name,redirect_uris_json,scopes_json,application_type,created_at) VALUES($1,'Client','[\"https://client.example/cb\"]','[\"arbitrary-registered-scope\"]','web',$2)", &[DYNAMIC.into(), utc().into()]).await;
        f
    }
    /// Another control over the same database and key with `settings` and `upstream` trust.
    pub fn control_with(
        &self,
        settings: Settings,
        upstream: Option<Arc<broker_control::UpstreamBearerVerifier>>,
    ) -> Control {
        provider(&self.db, &self.key, settings, upstream)
    }
    pub fn verifier(&self) -> Arc<broker_control::BrokerAccessVerifier> {
        verifier(&self.issuer)
    }
    pub async fn exec(&self, text: &str, params: &[SqlValue]) -> u64 {
        let mut tx = self.db.write(end()).await.unwrap();
        let changed = tx.exec(sql(text), params).await.unwrap();
        tx.commit().await.unwrap();
        changed
    }
    /// The first column of the first row.
    pub async fn scalar(&self, text: &str, params: &[SqlValue]) -> SqlValue {
        let mut tx = self.db.read(end()).await.unwrap();
        let row = tx.one(sql(text), params).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        row.into_values().remove(0)
    }
    pub async fn count(&self, text: &str, params: &[SqlValue]) -> i64 {
        match self.scalar(text, params).await {
            SqlValue::Int(n) => n,
            other => panic!("not a count: {other:?}"),
        }
    }
    /// A raw connection to the SQLite file, for suites that corrupt rows.
    pub fn sqlite(&self) -> Connection {
        let db = Connection::open(self.harness.sqlite_path()).unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        db
    }
    pub async fn add_user(&self, user: &str, subject: &str) {
        let hash = self.engine.hash(PASSWORD, end()).await.unwrap();
        self.exec("INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES($1,$2,'human',$3,$1,'','org','[]',1,0,1,$4,$4)", &[user.into(), subject.into(), hash.as_str().into(), utc().into()]).await;
    }
    pub async fn prepared(&self, raw: &str) -> PreparedOidcLogin {
        self.prepared_for(raw, "alice").await
    }
    pub async fn prepared_for(&self, raw: &str, user: &str) -> PreparedOidcLogin {
        let login = crate::control::local_login_with(self.engine.clone(), false);
        let LocalAuthStep::Complete(login) = login
            .password(
                &self.control,
                user,
                PASSWORD,
                None,
                LocalAuthBinding::OauthAuthorize(raw.as_bytes()),
            )
            .await
            .unwrap()
        else {
            panic!("genuine LOCAL completion required")
        };
        PreparedOidcLogin::try_from(login).unwrap()
    }
    pub async fn code(&self, dynamic: bool, offline: bool) -> OidcAuthorizationCode {
        self.code_for(dynamic, offline, "alice").await
    }
    pub async fn code_for(
        &self,
        dynamic: bool,
        offline: bool,
        user: &str,
    ) -> OidcAuthorizationCode {
        let login = crate::control::local_login_with(self.engine.clone(), false);
        issue_code(
            &self.control,
            &login,
            request(dynamic, offline),
            user,
            PASSWORD,
        )
        .await
    }
    pub async fn tokens(&self) -> i64 {
        self.count("SELECT count(*) FROM local_tokens", &[]).await
    }
    pub async fn code_exists(&self, raw: &str) -> bool {
        let hash = digester()
            .token(TokenKind::OidcAuthorizationCode, raw.as_bytes())
            .unwrap()
            .to_sql_hex();
        self.count(
            "SELECT count(*) FROM oidc_auth_requests WHERE code_hash=$1",
            &[hash.into()],
        )
        .await
            == 1
    }
    pub async fn close(self) {
        self.engine.close().await;
        self.db.close(end()).await.unwrap();
    }
}

pub use broker_presence::{OidcTokenHttpConfig, oidc_token_router};
pub use http_body_util::{BodyExt, Full};
pub use hyper::{
    Request, StatusCode,
    http::{HeaderMap, header},
};
pub use hyper_util::rt::TokioIo;
pub use std::net::SocketAddr;
pub use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
pub struct Server {
    pub address: SocketAddr,
    pub stop: oneshot::Sender<()>,
    pub join: JoinHandle<std::io::Result<()>>,
}
impl Server {
    /// The token endpoint over the fixture's control.
    pub async fn new(f: &Fixture, timeout: Duration) -> Self {
        let router = oidc_token_router(
            f.control.clone(),
            OidcTokenHttpConfig::new(timeout, n(8192)).unwrap(),
        );
        Self::router(router).await
    }
    pub async fn router(router: axum::Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        Self {
            address,
            stop,
            join,
        }
    }
    pub async fn send(&self, path: &str, body: &[u8], basic: Option<&str>, content: &str) -> Reply {
        self.send_method("POST", path, body, basic, content).await
    }
    pub async fn send_method(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        basic: Option<&str>,
        content: &str,
    ) -> Reply {
        let mut headers = vec![("content-type", content)];
        if let Some(value) = basic {
            headers.push(("authorization", value));
        }
        self.send_headers(method, path, body, &headers).await
    }
    pub async fn send_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Reply {
        let stream = TcpStream::connect(self.address).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", self.address.to_string())
            .header("connection", "close");
        for (key, value) in headers {
            request = request.header(*key, *value);
        }
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_request(
                request
                    .body(Full::new(hyper::body::Bytes::copy_from_slice(body)))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        drop(sender);
        driver.await.unwrap().unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: Zeroizing::new(body),
        }
    }
    pub async fn form(&self, fields: &[(&str, &str)]) -> Reply {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        self.send(
            "/oauth/token",
            body.as_bytes(),
            None,
            "application/x-www-form-urlencoded",
        )
        .await
    }
    pub async fn close(self) {
        let _ = self.stop.send(());
        self.join.await.unwrap().unwrap();
    }
}
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
}
impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    pub fn policy(&self) {
        assert_eq!(self.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(self.headers[header::PRAGMA], "no-cache");
        assert!(!self.headers.contains_key(header::SET_COOKIE));
    }
    pub fn error(&self, status: u16, code: &str) {
        self.policy();
        assert_eq!(self.status.as_u16(), status);
        assert_eq!(self.json()["error"], code);
        assert!(self.json().get("access_token").is_none());
    }
}
pub fn code_form(raw: &str) -> Vec<(&str, &str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("client_id", "graphit-cli"),
        ("code", raw),
        ("redirect_uri", "http://localhost:49152/oauth/callback"),
        ("code_verifier", VERIFIER),
    ]
}
