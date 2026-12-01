//! One [`Control`] over one backend, with helpers to seed users, bearers, grants and
//! installations and to mint Broker JWTs.
use crate::backend::{Backend, Harness, deadline};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_control::{
    Accept, AdminAccess, BrokerAccessVerifier, Control, Error, LocalAuthPolicy, LocalCaptcha,
    LocalCaptchaConfiguration, LocalLogin, LocalMfaAttemptLimiter, LocalMfaAttemptPolicy,
    LocalPasswordAdmission, LocalPasswordAdmissionPolicy, LocalPasswordEngine, Principal,
    db::{Db, Sql, Value},
};
use broker_security::{
    CredentialDigester, DigestLimits, LocalMfaProtector, LocalPasswordHasher, TokenKind,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value as Json, json};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const ISSUER: &str = "https://broker.test";
pub const AUDIENCE: &str = "broker-api";
pub const LOCAL_AUDIENCE: &str = "local-api";
pub const A: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
pub const B: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
/// The password of users seeded with [`Fixture::human`].
pub const PASSWORD: &str = "a sufficiently long fixture password";
const PASSWORD_PEPPER: [u8; 32] = [0x57; 32];
fn password_hasher() -> LocalPasswordHasher {
    LocalPasswordHasher::new(Zeroizing::new(PASSWORD_PEPPER.to_vec().into_boxed_slice())).unwrap()
}
/// A password engine with one worker over the fixture pepper.
pub async fn password_engine() -> Arc<LocalPasswordEngine> {
    Arc::new(
        LocalPasswordEngine::new(password_hasher(), n(1), deadline())
            .await
            .unwrap(),
    )
}
/// Local sign-in: two failures lock a username for a minute; MFA as asked.
pub async fn local_login(mfa_required: bool) -> Arc<LocalLogin> {
    local_login_with(password_engine().await, mfa_required)
}
/// [`local_login`] over an existing password engine.
pub fn local_login_with(engine: Arc<LocalPasswordEngine>, mfa_required: bool) -> Arc<LocalLogin> {
    let admission = LocalPasswordAdmission::new(
        LocalPasswordAdmissionPolicy {
            max_failures: n(2),
            window: Duration::from_secs(60),
            lockout: Duration::from_secs(60),
            workers: n(1),
            saturation_multiplier: n(4),
            max_tracked: n(4096),
        },
        &engine,
        LocalCaptcha::new(LocalCaptchaConfiguration::Disabled, n(1), n(4)).unwrap(),
    )
    .unwrap();
    let limiter = LocalMfaAttemptLimiter::new(
        LocalMfaAttemptPolicy::new(
            std::num::NonZeroU32::new(3).unwrap(),
            Duration::from_secs(60),
            Duration::from_secs(60),
            n(64),
        )
        .unwrap(),
    );
    Arc::new(
        LocalLogin::new(
            engine,
            admission,
            LocalMfaProtector::new(Zeroizing::new(vec![9; 32].into_boxed_slice())).unwrap(),
            LocalAuthPolicy::new(mfa_required, "Broker".into(), Duration::from_secs(600)).unwrap(),
            limiter,
        )
        .unwrap(),
    )
}
/// Administration over cookies and local bearers for [`LOCAL_AUDIENCE`].
pub fn admin_access() -> AdminAccess {
    AdminAccess {
        cookies: true,
        local_audience: Some(LOCAL_AUDIENCE.into()),
        local_scopes: Vec::new(),
    }
}

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
pub fn digester() -> CredentialDigester {
    CredentialDigester::new(
        Zeroizing::new(vec![7; 32].into_boxed_slice()),
        DigestLimits::new(n(256), n(8192), n(256), n(512), n(256)).unwrap(),
    )
    .unwrap()
}
pub fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64
}
/// A statement built at run time; leaked so it lives as long as its cached rewrite.
fn sql(text: &str) -> &'static Sql {
    Box::leak(Box::new(Sql::new(Box::leak(
        text.to_owned().into_boxed_str(),
    ))))
}

pub struct Fixture {
    pub harness: Harness,
    pub db: Db,
    pub control: Arc<Control>,
    key: EncodingKey,
}
impl Fixture {
    pub async fn new(backend: Backend) -> Self {
        let harness = backend.start().await;
        let db = harness.open().await.unwrap();
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let jwks = serde_json::from_value(json!({"keys":[{
            "kty":"OKP","crv":"Ed25519","kid":"control-key",
            "x":URL_SAFE_NO_PAD.encode(pair.public_key_raw())
        }]}))
        .unwrap();
        let verifier = BrokerAccessVerifier::new(ISSUER, AUDIENCE, None, &jwks, n(8192)).unwrap();
        let control = Control::new(
            db.clone(),
            Arc::new(digester()),
            Some(Arc::new(verifier)),
            Duration::from_secs(30),
        );
        Self {
            harness,
            db,
            control: Arc::new(control),
            key: EncodingKey::from_ed_der(&pair.serialize_der()),
        }
    }
    pub async fn exec(&self, text: &str, params: &[Value]) -> u64 {
        let mut tx = self.db.write(deadline()).await.unwrap();
        let changed = tx.exec(sql(text), params).await.unwrap();
        tx.commit().await.unwrap();
        changed
    }
    pub async fn scalar(&self, text: &str, params: &[Value]) -> Value {
        let mut tx = self.db.read(deadline()).await.unwrap();
        let row = tx.one(sql(text), params).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        row.into_values().remove(0)
    }

    /// A local user with `teams`; `kind` is `human` or `service`.
    pub async fn user(&self, username: &str, kind: &str, teams: &[&str]) {
        let now = now_micros();
        self.exec(
            "INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES($1,$2,$3,'',$1,'','org',$4,1,0,1,$5,$5)",
            &[
                username.into(),
                subject(username).into(),
                kind.into(),
                json!(teams).to_string().into(),
                now.into(),
            ],
        )
        .await;
    }
    /// A human local user who signs in with [`PASSWORD`].
    pub async fn human(&self, username: &str, change_required: bool) {
        let now = now_micros();
        let hash = password_hasher().hash(PASSWORD).unwrap();
        self.exec(
            "INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES($1,$2,'human',$3,$1,'','org','[]',1,$4,1,$5,$5)",
            &[
                username.into(),
                subject(username).into(),
                hash.as_str().into(),
                change_required.into(),
                now.into(),
            ],
        )
        .await;
    }
    /// Assigns `role` to the canonical `subject` (`local|…` for local users).
    pub async fn assign(&self, subject: &str, role: &str) {
        self.exec(
            "INSERT INTO role_assignments(subject,role,created_at) VALUES($1,$2,0)",
            &[subject.into(), role.into()],
        )
        .await;
    }
    /// A bearer for `username`: `gb_at_…` for humans, `gb_sc_…` for services.
    pub async fn bearer(
        &self,
        raw: &str,
        username: &str,
        audience: &str,
        scopes: &[&str],
        ttl: Duration,
    ) {
        let (kind, token_kind) = if raw.starts_with("gb_sc_") {
            ("service", TokenKind::ServiceCredential)
        } else {
            ("access", TokenKind::LocalAccess)
        };
        let hash = digester()
            .token(token_kind, raw.as_bytes())
            .unwrap()
            .to_sql_hex();
        let principal = json!({"issuer":"local","subject":subject(username),"username":username,
            "auth_method":"local-token","local_user_revision":1})
        .to_string();
        let now = now_micros();
        self.exec(
            "INSERT INTO local_tokens(token_hash,token_id,token_kind,subject,oidc_subject,principal_json,client_id,audience,resource,scopes_json,local_user_revision,family_id,auth_time,expires_at,created_at) VALUES($1,$2,$3,$4,'envelope',$5,'client',$6,'',$7,1,'',0,$8,$9)",
            &[
                hash.into(),
                raw.into(),
                kind.into(),
                subject(username).into(),
                principal.into(),
                audience.into(),
                json!(scopes).to_string().into(),
                (now + ttl.as_micros() as i64).into(),
                now.into(),
            ],
        )
        .await;
    }
    /// Replaces every grant with `rules` and moves the revision on.
    pub async fn grants(&self, rules: &[Json]) {
        for table in [
            "grant_capabilities",
            "grant_projects",
            "grant_s3_operations",
            "grant_s3_prefixes",
            "resource_grants",
        ] {
            self.exec(&format!("DELETE FROM {table}"), &[]).await;
        }
        for rule in rules {
            let text = |key: &str| Value::from(rule[key].as_str().unwrap_or(""));
            let id = text("id");
            self.exec(
                "INSERT INTO resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at) VALUES($1,'fixture',$2,$3,$4,0,0)",
                &[id.clone(), text("access"), text("principal"), text("route")],
            )
            .await;
            for (key, table) in [
                ("capabilities", "grant_capabilities"),
                ("projects", "grant_projects"),
                ("operations", "grant_s3_operations"),
                ("prefixes", "grant_s3_prefixes"),
            ] {
                for value in rule[key].as_array().into_iter().flatten() {
                    self.exec(
                        &format!("INSERT INTO {table}(grant_id,value) VALUES($1,$2)"),
                        &[id.clone(), value.as_str().unwrap().into()],
                    )
                    .await;
                }
            }
        }
        self.exec(
            "UPDATE resource_acl_state SET revision=revision+1 WHERE id=1",
            &[],
        )
        .await;
    }

    /// A Broker access JWT for `sub`; `extra` claims replace the defaults.
    pub fn jwt(&self, sub: &str, scopes: &[&str], extra: Json) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({"iss":ISSUER,"sub":sub,"aud":AUDIENCE,"iat":now-1,"exp":now+600,
            "token_use":"access","client_id":"client","jti":format!("jti-{sub}-{now}"),
            "scope":scopes.join(" ")});
        for (key, value) in extra.as_object().into_iter().flatten() {
            claims[key] = value.clone();
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("control-key".into());
        jsonwebtoken::encode(&header, &claims, &self.key).unwrap()
    }
    pub async fn local(&self, raw: &str, scopes: &[&str]) -> Result<Principal, Error> {
        let accept = Accept {
            native: false,
            local: Some(LOCAL_AUDIENCE.into()),
            upstream: false,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            indexing_job: false,
        };
        self.control.authenticate(raw, &accept).await
    }
    pub async fn native(&self, raw: &str, scopes: &[&str]) -> Result<Principal, Error> {
        let accept = Accept {
            native: true,
            local: None,
            upstream: false,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            indexing_job: false,
        };
        self.control.authenticate(raw, &accept).await
    }
    /// A local human `username`, authenticated.
    pub async fn alice(&self, username: &str, teams: &[&str]) -> Principal {
        self.user(username, "human", teams).await;
        let raw = format!("gb_at_{username}");
        self.bearer(
            &raw,
            username,
            LOCAL_AUDIENCE,
            &[],
            Duration::from_secs(600),
        )
        .await;
        self.local(&raw, &[]).await.unwrap()
    }
}
pub fn subject(username: &str) -> String {
    format!("{username}-subject")
}
/// A grant rule for [`Fixture::grants`].
pub fn rule(id: &str, access: &str, principal: &str, caps: &[&str], projects: &[&str]) -> Json {
    json!({"id":id,"access":access,"principal":principal,"capabilities":caps,"projects":projects})
}
