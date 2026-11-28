//! Private Native and Web OAuth / SQL / STSv3 fixture for actual Hub consumers.
//! Web mode composes the productive LOCAL browser, token and discovery producers.
#[allow(
    dead_code,
    reason = "shared PostgreSQL support also serves other integration suites"
)]
#[path = "../../broker-control/tests/support/mod.rs"]
mod support;
#[allow(
    dead_code,
    reason = "shared MinIO support also serves other integration suites"
)]
#[path = "../../broker-storage/tests/support_aws/mod.rs"]
mod support_aws;
// Reuse the canonical Server metadata producer without a fixture-only public API.
#[allow(
    dead_code,
    reason = "productive Server discovery is reused; its embeddings routes are not fixture capabilities"
)]
#[path = "../../broker-server/src/discovery.rs"]
mod discovery;

use axum::{Json, routing::get};
use broker_control::{
    BrokerAccessIssuer, BrokerAccessTokenInput, BrokerAccessVerifier, PostgresConfig,
    PostgresControlStore, StorageModule, StorageScope,
};
use broker_presence::{
    BrokerOwnReadHttpConfig, BrokerProjectAuthorizationHttpConfig, BrokerPublishHttpConfig,
    BrokerStorageCredentialsHttpConfig, FilesystemStorageHttp, LocalStorageCredentialsHttpConfig,
    RealtimeHttpConfig, RealtimeServerRuntime, broker_instance_inventory_router,
    broker_project_authorization_router, broker_realtime_router, storage_credentials_router,
};
use broker_storage::{
    AwsCredentialSource, AwsEndpointTransport, AwsStorageIssuer, AwsStorageRoute,
    AwsStorageRouteConfig, FilesystemGatewayConfig, FilesystemStorageIssuer,
    FilesystemStorageRoute, FilesystemStorageRouteConfig, FilesystemStore, FilesystemStoreConfig,
    PrivateStaticCredentials, StorageCredentialsService, StorageIssuer,
};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx_core::{connection::Connection, executor::Executor};
use sqlx_postgres::PgConnection;
use std::{
    io::{BufRead, Write},
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use support::{Fixture, deadline, n};
use support_aws::Minio;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use zeroize::Zeroizing;

const API_AUDIENCE: &str = "broker-api";
const CLIENT_ID: &str = "native-client";
const SUBJECT: &str = "native-subject";
const SCOPE: &str = "openid fixture";
const REDIRECT: &str = "/auth/callback";
const ACCESS_TTL_SECONDS: u64 = 600;
const REGION: &str = "us-east-1";
const ROUTE: &str = "primary";

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Start {
        project_id: String,
        #[serde(default, deserialize_with = "present_string")]
        second_project_id: Option<String>,
        #[serde(default)]
        standalone: bool,
        #[serde(default)]
        standalone_catalog: bool,
    },
    StartWeb {
        project_id: String,
        #[serde(default)]
        standalone_catalog: bool,
        #[serde(default)]
        hub_storage_write: bool,
        #[serde(default)]
        now_read: bool,
        #[serde(default, deserialize_with = "present_string")]
        second_project_id: Option<String>,
        authorization_ttl_seconds: u64,
        local_challenge_ttl_seconds: u64,
        access_ttl_seconds: u64,
        refresh_ttl_seconds: u64,
    },
    HoldSts {},
    AwaitSts {},
    ReleaseSts {},
    Shutdown {},
}
impl Command {
    fn setup(self) -> Result<Setup, Failure> {
        match self {
            Self::Start {
                project_id,
                second_project_id,
                standalone,
                standalone_catalog,
            } => {
                if standalone_catalog && !standalone {
                    return Err(Failure::InvalidCommand);
                }
                let mut setup = Setup::new(project_id, second_project_id)?;
                setup.standalone = standalone;
                setup.standalone_catalog = standalone_catalog;
                Ok(setup)
            }
            Self::StartWeb {
                project_id,
                standalone_catalog,
                hub_storage_write,
                now_read,
                second_project_id,
                authorization_ttl_seconds,
                local_challenge_ttl_seconds,
                access_ttl_seconds,
                refresh_ttl_seconds,
            } => {
                let mut settings = WebSettings::new(
                    authorization_ttl_seconds,
                    local_challenge_ttl_seconds,
                    access_ttl_seconds,
                    refresh_ttl_seconds,
                )?;
                let mut setup = Setup::new(project_id, second_project_id)?;
                settings.now_read = now_read;
                settings.hub_storage_write = hub_storage_write;
                setup.standalone = standalone_catalog;
                setup.standalone_catalog = standalone_catalog;
                setup.web = Some(settings);
                Ok(setup)
            }
            Self::HoldSts {} | Self::AwaitSts {} | Self::ReleaseSts {} | Self::Shutdown {} => {
                Err(Failure::InvalidCommand)
            }
        }
    }
}
#[derive(Clone, Copy)]
struct WebSettings {
    now_read: bool,
    hub_storage_write: bool,
    authorization_ttl: Duration,
    local_challenge_ttl: Duration,
    access_ttl: Duration,
    refresh_ttl: Duration,
}
impl WebSettings {
    fn new(
        authorization: u64,
        local_challenge: u64,
        access: u64,
        refresh: u64,
    ) -> Result<Self, Failure> {
        let settings = Self {
            now_read: false,
            hub_storage_write: false,
            authorization_ttl: Duration::from_secs(authorization),
            local_challenge_ttl: Duration::from_secs(local_challenge),
            access_ttl: Duration::from_secs(access),
            refresh_ttl: Duration::from_secs(refresh),
        };
        for ttl in [
            settings.authorization_ttl,
            settings.local_challenge_ttl,
            settings.access_ttl,
            settings.refresh_ttl,
        ] {
            if ttl.is_zero() || std::time::Instant::now().checked_add(ttl).is_none() {
                return Err(Failure::InvalidCommand);
            }
        }
        broker_control::OidcTokenExchangePolicy::new(settings.access_ttl, settings.refresh_ttl)
            .map_err(|_| Failure::InvalidCommand)?;
        settings.authorization(&[])?;
        broker_control::LocalAuthPolicy::new(
            false,
            "Graphit Broker".into(),
            settings.local_challenge_ttl,
        )
        .map_err(|_| Failure::InvalidCommand)?;
        Ok(settings)
    }
    fn authorization(
        &self,
        resources: &[String],
    ) -> Result<Arc<broker_control::OidcAuthorizationPolicy>, Failure> {
        use broker_control::{
            OidcAuthorizationConfiguration, OidcAuthorizationLimits, OidcAuthorizationPolicy,
        };
        Ok(Arc::new(
            OidcAuthorizationPolicy::new(
                OidcAuthorizationConfiguration {
                    cli_client_id: CLIENT_ID.into(),
                    cli_redirect_path: REDIRECT.into(),
                    api_audience: API_AUDIENCE.into(),
                    accepted_resources: resources.to_vec(),
                    dynamic_registration: true,
                    authorization_ttl: self.authorization_ttl,
                },
                OidcAuthorizationLimits::new(n(65536), n(8192))
                    .map_err(|_| Failure::InvalidCommand)?,
            )
            .map_err(|_| Failure::InvalidCommand)?,
        ))
    }
}
struct Setup {
    project_id: String,
    second_project_id: Option<String>,
    web: Option<WebSettings>,
    standalone: bool,
    standalone_catalog: bool,
}
impl Setup {
    fn new(project_id: String, second_project_id: Option<String>) -> Result<Self, Failure> {
        StorageScope::project(&project_id, StorageModule::Hub)
            .map_err(|_| Failure::InvalidCommand)?;
        if let Some(second) = &second_project_id {
            StorageScope::project(second, StorageModule::Hub)
                .map_err(|_| Failure::InvalidCommand)?;
            if second == &project_id {
                return Err(Failure::InvalidCommand);
            }
        }
        Ok(Self {
            project_id,
            second_project_id,
            web: None,
            standalone: false,
            standalone_catalog: false,
        })
    }
}
#[derive(Debug)]
enum Failure {
    InvalidCommand,
    Input,
    Output,
    Setup,
    Server,
    Shutdown,
}
impl Failure {
    fn message(&self) -> &'static str {
        match self {
            Self::InvalidCommand => "invalid Hub storage fixture command",
            Self::Input => "Hub storage fixture input failed",
            Self::Output => "Hub storage fixture output failed",
            Self::Setup => "Hub storage fixture setup failed",
            Self::Server => "Hub storage fixture server failed",
            Self::Shutdown => "Hub storage fixture shutdown failed",
        }
    }
}
fn read_command(input: &mut impl BufRead) -> Result<Option<Command>, Failure> {
    let mut line = String::new();
    if input.read_line(&mut line).map_err(|_| Failure::Input)? == 0 {
        return Ok(None);
    }
    serde_json::from_str(&line)
        .map(Some)
        .map_err(|_| Failure::InvalidCommand)
}
fn emit(output: &mut impl Write, value: &impl Serialize) -> Result<(), Failure> {
    serde_json::to_writer(&mut *output, value).map_err(|_| Failure::Output)?;
    output.write_all(b"\n").map_err(|_| Failure::Output)?;
    output.flush().map_err(|_| Failure::Output)
}
fn config(pg: &Fixture) -> Result<PostgresConfig, Failure> {
    PostgresConfig::new(
        broker_control::PostgresEndpoint {
            host: "127.0.0.1".into(),
            port: std::num::NonZeroU16::new(pg.port).ok_or(Failure::Setup)?,
            database: "postgres".into(),
        },
        broker_control::PostgresCredentials::new(
            "hub_storage_owner".into(),
            Zeroizing::new("fixture-owner".into()),
        ),
        pg.ca.clone(),
        broker_control::ConnectionLimits {
            text_bytes: n(256),
            ca_bytes: n(8192),
        },
        support::pool(2),
        support::limits(),
    )
    .map_err(|_| Failure::Setup)
}
const UNPUBLISH_CATALOG_IDS: [&str; 2] = ["fixture/web-file-reader", "fixture/web-publication"];
fn unpublish_catalog_prefixes() -> [String; 2] {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    UNPUBLISH_CATALOG_IDS.map(|id| {
        format!(
            "v1/projects/{{project}}/registry/skill/{}.json",
            URL_SAFE_NO_PAD.encode(id.as_bytes())
        )
    })
}
async fn grants(control: &mut PgConnection, setup: &Setup, origin: &str) -> Result<(), Failure> {
    let project = &setup.project_id;
    let catalog_prefixes = unpublish_catalog_prefixes();
    let catalog_roots: Vec<_> = catalog_prefixes.iter().map(String::as_str).collect();
    let mut tx = control.begin().await.map_err(|_| Failure::Setup)?;
    let mut publication_grants = vec![
        ("hub-resolve", project, "hub", "", &[][..], &[][..]),
        (
            "hub-objects",
            project,
            "s3",
            ROUTE,
            &["read", "write"][..],
            &[
                "v1/projects/{project}/registry",
                "v1/projects/{project}/artifacts",
                "v1/projects/{project}/hub/metadata",
            ][..],
        ),
        (
            "hub-staging",
            project,
            "s3",
            ROUTE,
            &["write", "delete"][..],
            &["v1/projects/{project}/artifacts/staging"][..],
        ),
    ];
    if setup.web.is_none_or(|web| web.hub_storage_write) {
        publication_grants.push((
            "hub-catalog-delete",
            project,
            "s3",
            ROUTE,
            &["delete"][..],
            catalog_roots.as_slice(),
        ));
    }
    if let Some(second) = setup
        .second_project_id
        .as_ref()
        .filter(|_| setup.web.is_some())
    {
        publication_grants.extend([
            (
                "hub-second-objects",
                second,
                "s3",
                ROUTE,
                &["read", "write"][..],
                &[
                    "v1/projects/{project}/registry",
                    "v1/projects/{project}/artifacts",
                ][..],
            ),
            (
                "hub-second-metadata",
                second,
                "s3",
                ROUTE,
                &["write"][..],
                &["v1/projects/{project}/hub/metadata/project.json"][..],
            ),
            (
                "hub-second-staging",
                second,
                "s3",
                ROUTE,
                &["write", "delete"][..],
                &["v1/projects/{project}/artifacts/staging"][..],
            ),
        ]);
    }
    for (id, project, cap, route, operations, prefixes) in publication_grants {
        sqlx_core::query::query("INSERT INTO public.resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at) VALUES($1,'Hub process fixture','subject',$2,$3,0,0)")
            .bind(id).bind(format!("{origin}|{SUBJECT}")).bind(route)
            .execute(&mut *tx).await.map_err(|_| Failure::Setup)?;
        sqlx_core::query::query(
            "INSERT INTO public.grant_capabilities(grant_id,value) VALUES($1,$2)",
        )
        .bind(id)
        .bind(cap)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
        sqlx_core::query::query("INSERT INTO public.grant_projects(grant_id,value) VALUES($1,$2)")
            .bind(id)
            .bind(project)
            .execute(&mut *tx)
            .await
            .map_err(|_| Failure::Setup)?;
        for (statement, values) in [
            (
                "INSERT INTO public.grant_s3_operations(grant_id,value) VALUES($1,$2)",
                operations,
            ),
            (
                "INSERT INTO public.grant_s3_prefixes(grant_id,value) VALUES($1,$2)",
                prefixes,
            ),
        ] {
            for value in values {
                sqlx_core::query::query(statement)
                    .bind(id)
                    .bind(*value)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| Failure::Setup)?;
            }
        }
    }
    for (id, capability) in [
        ("inventory-read", "presence:read"),
        ("inventory-publish", "presence:publish"),
    ] {
        sqlx_core::query::query("INSERT INTO public.resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at) VALUES($1,'Hub process inventory','subject',$2,'',0,0)")
            .bind(id).bind(format!("{origin}|{SUBJECT}"))
            .execute(&mut *tx).await.map_err(|_| Failure::Setup)?;
        sqlx_core::query::query(
            "INSERT INTO public.grant_capabilities(grant_id,value) VALUES($1,$2)",
        )
        .bind(id)
        .bind(capability)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
        for inventory_project in std::iter::once(project).chain(setup.second_project_id.iter()) {
            sqlx_core::query::query(
                "INSERT INTO public.grant_projects(grant_id,value) VALUES($1,$2)",
            )
            .bind(id)
            .bind(inventory_project)
            .execute(&mut *tx)
            .await
            .map_err(|_| Failure::Setup)?;
        }
    }
    tx.execute("UPDATE public.resource_acl_state SET revision=revision+1,updated_at=0 WHERE id=1")
        .await
        .map_err(|_| Failure::Setup)?;
    tx.commit().await.map_err(|_| Failure::Setup)
}

const WEB_USERNAME: &str = "hub-storage-web";
const WEB_RAW_SUBJECT: &str = "hub-storage-web-human";
const WEB_SCOPE: &str = "openid profile email offline_access";
#[derive(Serialize)]
struct WebReady<'a> {
    subject: &'a str,
    username: &'static str,
    password: &'a str,
    scope: &'static str,
}
struct WebRuntime {
    local: Arc<broker_presence::LocalLoginRuntime>,
    first: WebIdentity,
    second: Option<WebIdentity>,
}
struct WebIdentity {
    username: &'static str,
    subject: String,
    password: Zeroizing<String>,
}
impl WebIdentity {
    async fn prepare(
        engine: &broker_control::LocalPasswordEngine,
        control: &mut PgConnection,
        username: &'static str,
        raw_subject: &str,
    ) -> Result<Self, Failure> {
        let password = private_random()?;
        let hash = engine
            .hash(&password, deadline())
            .await
            .map_err(|_| Failure::Setup)?;
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::Setup)?
                .as_micros(),
        )
        .map_err(|_| Failure::Setup)?;
        sqlx_core::query::query("INSERT INTO public.local_users(username,subject,identity_kind,password_hash,name,email,organization,teams_json,enabled,password_change_required,revision,created_at,updated_at) VALUES($1,$2,'human',$3,'','','','[]',1,0,1,$4,$4)")
            .bind(username).bind(raw_subject).bind(hash.as_str()).bind(now)
            .execute(&mut *control).await.map_err(|_| Failure::Setup)?;
        let subject = support::digester()
            .oidc_subject(b"local", raw_subject.as_bytes())
            .map_err(|_| Failure::Setup)?
            .as_str()
            .to_owned();
        Ok(Self {
            username,
            subject,
            password,
        })
    }
    fn ready(&self) -> WebReady<'_> {
        WebReady {
            subject: &self.subject,
            username: self.username,
            password: &self.password,
            scope: WEB_SCOPE,
        }
    }
}
fn private_random() -> Result<Zeroizing<String>, Failure> {
    use base64::Engine;
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Failure::Setup)?;
    Ok(Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes.as_ref()),
    ))
}
async fn web_grants(
    control: &mut PgConnection,
    project: &str,
    origin: &str,
    subject: &str,
    grant_ids: (&str, &str),
    now_read: bool,
    hub_storage_write: bool,
) -> Result<(), Failure> {
    let mut tx = control.begin().await.map_err(|_| Failure::Setup)?;
    let staging_grant = format!("{}-staging", grant_ids.1);
    let catalog_grant = format!("{}-catalog-delete", grant_ids.1);
    let mut grants = vec![
        (grant_ids.0, "hub", "", subject),
        (grant_ids.1, "s3", ROUTE, subject),
    ];
    if hub_storage_write {
        grants.push((staging_grant.as_str(), "s3", ROUTE, subject));
        grants.push((catalog_grant.as_str(), "s3", ROUTE, subject));
    }
    if now_read {
        grants.extend([
            ("web-now-read", "presence:read", "", subject),
            ("web-task-read", "task:read", "", subject),
            ("now-publisher-task-read", "task:read", "", SUBJECT),
        ]);
    }
    for (id, capability, route, principal) in grants {
        sqlx_core::query::query("INSERT INTO public.resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at) VALUES($1,'Web Hub fixture','subject',$2,$3,0,0)")
            .bind(id).bind(format!("{origin}|{principal}")).bind(route)
            .execute(&mut *tx).await.map_err(|_| Failure::Setup)?;
        sqlx_core::query::query(
            "INSERT INTO public.grant_capabilities(grant_id,value) VALUES($1,$2)",
        )
        .bind(id)
        .bind(capability)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
        sqlx_core::query::query("INSERT INTO public.grant_projects(grant_id,value) VALUES($1,$2)")
            .bind(id)
            .bind(project)
            .execute(&mut *tx)
            .await
            .map_err(|_| Failure::Setup)?;
    }
    let operations: &[&str] = if hub_storage_write {
        &["read", "write"]
    } else {
        &["read"]
    };
    for operation in operations {
        sqlx_core::query::query(
            "INSERT INTO public.grant_s3_operations(grant_id,value) VALUES($1,$2)",
        )
        .bind(grant_ids.1)
        .bind(operation)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
    }
    let mut prefixes = vec![
        "v1/projects/{project}/registry",
        "v1/projects/{project}/artifacts",
    ];
    if hub_storage_write {
        prefixes.push("v1/projects/{project}/hub/metadata/project.json");
    }
    for prefix in prefixes {
        sqlx_core::query::query(
            "INSERT INTO public.grant_s3_prefixes(grant_id,value) VALUES($1,$2)",
        )
        .bind(grant_ids.1)
        .bind(prefix)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
    }
    if hub_storage_write {
        sqlx_core::query::query(
            "INSERT INTO public.grant_s3_operations(grant_id,value) VALUES($1,'delete')",
        )
        .bind(&staging_grant)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
        sqlx_core::query::query("INSERT INTO public.grant_s3_prefixes(grant_id,value) VALUES($1,'v1/projects/{project}/artifacts/staging')")
            .bind(&staging_grant).execute(&mut *tx).await.map_err(|_| Failure::Setup)?;
        sqlx_core::query::query(
            "INSERT INTO public.grant_s3_operations(grant_id,value) VALUES($1,'delete')",
        )
        .bind(&catalog_grant)
        .execute(&mut *tx)
        .await
        .map_err(|_| Failure::Setup)?;
        for prefix in unpublish_catalog_prefixes() {
            sqlx_core::query::query(
                "INSERT INTO public.grant_s3_prefixes(grant_id,value) VALUES($1,$2)",
            )
            .bind(&catalog_grant)
            .bind(prefix)
            .execute(&mut *tx)
            .await
            .map_err(|_| Failure::Setup)?;
        }
    }
    tx.execute("UPDATE public.resource_acl_state SET revision=revision+1,updated_at=0 WHERE id=1")
        .await
        .map_err(|_| Failure::Setup)?;
    tx.commit().await.map_err(|_| Failure::Setup)
}
impl WebRuntime {
    async fn prepare(
        store: Arc<PostgresControlStore>,
        control: &mut PgConnection,
        issuer: Arc<BrokerAccessIssuer>,
        verifier: Arc<BrokerAccessVerifier>,
        origin: &str,
        resource: &str,
        setup: &Setup,
    ) -> Result<(axum::Router, Self), Failure> {
        let settings = setup.web.ok_or(Failure::Setup)?;
        use broker_control::{
            LocalAuthPolicy, LocalCaptcha, LocalCaptchaConfiguration, LocalMfaAttemptLimiter,
            LocalMfaAttemptPolicy, LocalPasswordAdmission, LocalPasswordAdmissionPolicy,
            LocalPasswordEngine, OidcTokenExchangePolicy,
        };
        use broker_presence::{
            LocalLoginRuntime, OidcBrowserHttpConfig, OidcRegistrationHttpConfig,
            OidcTokenHttpConfig, oidc_browser_router, oidc_registration_router, oidc_token_router,
        };
        use broker_security::{LocalMfaProtector, LocalPasswordHasher};
        let resources = [resource.to_owned()];
        let authorization = settings.authorization(&resources)?;
        let token_policy = Arc::new(
            OidcTokenExchangePolicy::new(settings.access_ttl, settings.refresh_ttl)
                .map_err(|_| Failure::Setup)?,
        );
        let mut pepper = Zeroizing::new(vec![0u8; 32].into_boxed_slice());
        getrandom::fill(pepper.as_mut()).map_err(|_| Failure::Setup)?;
        let hasher = LocalPasswordHasher::new(pepper.clone()).map_err(|_| Failure::Setup)?;
        let mfa = LocalMfaProtector::new(pepper).map_err(|_| Failure::Setup)?;
        let policy =
            LocalAuthPolicy::new(false, "Graphit Broker".into(), settings.local_challenge_ttl)
                .map_err(|_| Failure::Setup)?;
        let limiter = LocalMfaAttemptLimiter::new(
            LocalMfaAttemptPolicy::new(
                std::num::NonZeroU32::new(5).ok_or(Failure::Setup)?,
                Duration::from_secs(60),
                Duration::from_secs(300),
                n(4096),
            )
            .map_err(|_| Failure::Setup)?,
        );
        let captcha = LocalCaptcha::new(LocalCaptchaConfiguration::Disabled, n(1), n(2))
            .map_err(|_| Failure::Setup)?;
        let engine = Arc::new(
            LocalPasswordEngine::new(hasher, n(1), deadline())
                .await
                .map_err(|_| Failure::Setup)?,
        );
        let prepared = async {
            let admission = Arc::new(
                LocalPasswordAdmission::new(
                    LocalPasswordAdmissionPolicy {
                        max_failures: n(5),
                        window: Duration::from_secs(60),
                        lockout: Duration::from_secs(300),
                        workers: n(1),
                        saturation_multiplier: n(2),
                        max_tracked: n(4096),
                    },
                    &engine,
                    captcha,
                )
                .map_err(|_| Failure::Setup)?,
            );
            let local = Arc::new(LocalLoginRuntime::new(
                engine.clone(),
                admission,
                support::digester(),
                mfa,
                policy,
                limiter,
            ));
            let first =
                WebIdentity::prepare(&engine, control, WEB_USERNAME, WEB_RAW_SUBJECT).await?;
            web_grants(
                control,
                &setup.project_id,
                origin,
                &first.subject,
                ("web-hub-resolve", "web-hub-objects"),
                settings.now_read,
                settings.hub_storage_write,
            )
            .await?;
            let second = if let Some(project) = setup.second_project_id.as_deref() {
                let identity = WebIdentity::prepare(
                    &engine,
                    control,
                    "hub-storage-web-second",
                    "hub-storage-web-human-second",
                )
                .await?;
                web_grants(
                    control,
                    project,
                    origin,
                    &identity.subject,
                    ("web-second-hub-resolve", "web-second-hub-objects"),
                    false,
                    false,
                )
                .await?;
                Some(identity)
            } else {
                None
            };
            let browser = oidc_browser_router(
                store.clone(),
                OidcBrowserHttpConfig {
                    authorization: authorization.clone(),
                    body_bytes: n(65536),
                    request_timeout: Duration::from_secs(10),
                    cookie_secure: false,
                },
                Some(local.clone()),
                None,
            )
            .map_err(|_| Failure::Setup)?;
            let registration = oidc_registration_router(
                store.clone(),
                authorization.clone(),
                OidcRegistrationHttpConfig::new(Duration::from_secs(10))
                    .map_err(|_| Failure::Setup)?,
            );
            let introspection = broker_presence::oidc_introspection_router(
                store.clone(),
                verifier.clone(),
                authorization.clone(),
                broker_presence::OidcIntrospectionHttpConfig {
                    request_timeout: Duration::from_secs(10),
                    body_bytes: n(65536),
                },
            )
            .map_err(|_| Failure::Setup)?;
            let userinfo = broker_presence::oidc_userinfo_router(
                store.clone(),
                verifier.clone(),
                authorization.clone(),
                None,
                broker_presence::OidcUserInfoHttpConfig {
                    request_timeout: Duration::from_secs(10),
                    body_bytes: n(65536),
                },
            )
            .map_err(|_| Failure::Setup)?;
            let end_session = broker_presence::oidc_end_session_router(
                store.clone(),
                verifier.clone(),
                authorization.clone(),
                broker_presence::OidcEndSessionHttpConfig {
                    request_timeout: Duration::from_secs(10),
                    body_bytes: n(65536),
                },
            )
            .map_err(|_| Failure::Setup)?;
            let revocation = broker_presence::oidc_revocation_router(
                store.clone(),
                verifier,
                authorization.clone(),
                broker_presence::OidcRevocationHttpConfig {
                    request_timeout: Duration::from_secs(10),
                    body_bytes: n(65536),
                },
            )
            .map_err(|_| Failure::Setup)?;
            let tokens = oidc_token_router(
                store,
                issuer.clone(),
                authorization,
                token_policy,
                OidcTokenHttpConfig::new(Duration::from_secs(10), n(65536))
                    .map_err(|_| Failure::Setup)?,
            )
            .map_err(|_| Failure::Setup)?;
            let keys = serde_json::to_value(issuer.jwks()).map_err(|_| Failure::Setup)?;
            let router = browser
                .merge(registration)
                .merge(tokens)
                .merge(introspection)
                .merge(userinfo)
                .merge(revocation)
                .merge(end_session)
                .merge(
                    discovery::Discovery::new(
                        origin,
                        API_AUDIENCE,
                        CLIENT_ID,
                        REDIRECT,
                        &resources,
                        true,
                    )
                    .router(),
                )
                .route(
                    "/v1/oidc/keys",
                    get(move || {
                        let value = keys.clone();
                        async move { Json(value) }
                    }),
                );
            Ok((
                router,
                Self {
                    local,
                    first,
                    second,
                },
            ))
        }
        .await;
        if prepared.is_err() {
            engine.close().await;
        }
        prepared
    }
    fn ready(&self) -> WebReady<'_> {
        self.first.ready()
    }
}

// Setup-only LocalS3 capability. It is independent of Broker STS grants and JWT identity.
struct StandaloneStorage {
    prefix: String,
    access_key_id: Zeroizing<String>,
    secret_access_key: Zeroizing<String>,
    expires_at: i64,
}
#[derive(Serialize)]
struct StandaloneStorageReady<'a> {
    bucket: &'a str,
    region: &'static str,
    endpoint: &'a str,
    prefix: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    expires_at: i64,
}
impl StandaloneStorage {
    fn create(
        minio: &Minio,
        project: &str,
        catalog: bool,
        publisher: bool,
    ) -> Result<Self, Failure> {
        let prefix = format!("standalone/{project}");
        let mut access_key_id = private_random()?;
        // MinIO service-account keys admit 3..=20 characters. Keep 120 random bits.
        access_key_id.truncate(20);
        let mut secret_access_key = private_random()?;
        // The service-account API admits 8..=40 secret characters.
        secret_access_key.truncate(40);
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::Setup)?
                .as_secs(),
        )
        .map_err(|_| Failure::Setup)?;
        let expires_at = now.checked_add(1800).ok_or(Failure::Setup)?;
        let expiry = chrono::DateTime::<chrono::Utc>::from_timestamp(expires_at, 0)
            .ok_or(Failure::Setup)?
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let mut statements = vec![json!({
            "Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],
            "Resource":[format!("arn:aws:s3:::{}/{prefix}/*", minio.bucket)]
        })];
        if catalog {
            statements.push(json!({
                "Effect":"Allow","Action":["s3:ListBucket"],
                "Resource":[format!("arn:aws:s3:::{}", minio.bucket)],
                "Condition":{"StringLike":{"s3:prefix":[prefix,format!("{prefix}/*")]}}
            }));
        }
        if publisher {
            // SDK producer IDs vary within this already admitted setup namespace.
            statements.push(json!({
                "Effect":"Allow","Action":["s3:DeleteObject"],
                "Resource":[format!("arn:aws:s3:::{}/{prefix}/v1/projects/*/artifacts/staging/native-upload-*", minio.bucket)]
            }));
        }
        let policy = json!({"Version":"2012-10-17","Statement":statements});
        let mut file = tempfile::NamedTempFile::new().map_err(|_| Failure::Setup)?;
        serde_json::to_writer(&mut file, &policy).map_err(|_| Failure::Setup)?;
        file.flush().map_err(|_| Failure::Setup)?;
        minio.admin(&[
            "admin",
            "accesskey",
            "create",
            "fixture",
            minio.caller_key.as_str(),
            "--access-key",
            access_key_id.as_str(),
            "--secret-key",
            secret_access_key.as_str(),
            "--policy",
            file.path().to_str().ok_or(Failure::Setup)?,
            "--expiry",
            &expiry,
        ]);
        Ok(Self {
            prefix,
            access_key_id,
            secret_access_key,
            expires_at,
        })
    }
    fn ready<'a>(&'a self, minio: &'a Minio) -> StandaloneStorageReady<'a> {
        StandaloneStorageReady {
            bucket: &minio.bucket,
            region: REGION,
            endpoint: &minio.endpoint,
            prefix: &self.prefix,
            access_key_id: &self.access_key_id,
            secret_access_key: &self.secret_access_key,
            session_token: None,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Serialize)]
struct Ready<'a> {
    event: &'static str,
    endpoint: &'a str,
    issuer: &'a str,
    api_audience: &'static str,
    resource: &'a str,
    client_id: &'static str,
    subject: &'static str,
    scope: &'static str,
    redirect_uri_path: &'static str,
    expires_at: u64,
    access_bearer: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    web: Option<WebReady<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_second: Option<WebReady<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standalone_storage: Option<StandaloneStorageReady<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standalone_publisher_storage: Option<StandaloneStorageReady<'a>>,
    project_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    second_project_id: Option<&'a str>,
    bucket: &'a str,
    region: &'static str,
    storage_endpoint: &'a str,
    prefix: &'a str,
}
/// One private observation/release pair per completed productive STSv3 response.
#[derive(Default)]
struct StsBarrier {
    gate: tokio::sync::Mutex<Option<StsGate>>,
}
struct StsGate {
    entered: Option<oneshot::Sender<()>>,
    observed: Option<oneshot::Receiver<()>>,
    release: Option<oneshot::Sender<()>>,
    response: Option<oneshot::Receiver<()>>,
    finish: Option<oneshot::Sender<()>>,
    done: oneshot::Receiver<()>,
}
impl StsBarrier {
    async fn hold(&self) -> Result<(), Failure> {
        let mut gate = self.gate.lock().await;
        if gate.as_mut().is_some_and(|gate| {
            matches!(
                gate.done.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            )
        }) {
            return Err(Failure::InvalidCommand);
        }
        let (entered, observed) = oneshot::channel();
        let (release, response) = oneshot::channel();
        let (finish, done) = oneshot::channel();
        *gate = Some(StsGate {
            entered: Some(entered),
            observed: Some(observed),
            release: Some(release),
            response: Some(response),
            finish: Some(finish),
            done,
        });
        Ok(())
    }
    async fn retain(&self) {
        let waiting = {
            let mut gate = self.gate.lock().await;
            gate.as_mut().and_then(|gate| {
                Some((
                    gate.response.take()?,
                    gate.entered.take()?,
                    gate.finish.take()?,
                ))
            })
        };
        if let Some((response, entered, finish)) = waiting {
            let _ = entered.send(());
            let _ = response.await;
            let _ = finish.send(());
        }
    }
    async fn await_entered(&self) -> Result<(), Failure> {
        let observed = self
            .gate
            .lock()
            .await
            .as_mut()
            .and_then(|gate| gate.observed.take())
            .ok_or(Failure::InvalidCommand)?;
        tokio::time::timeout(Duration::from_secs(30), observed)
            .await
            .map_err(|_| Failure::Server)?
            .map_err(|_| Failure::Server)
    }
    async fn release(&self) {
        let mut slot = self.gate.lock().await;
        if let Some(gate) = slot.as_mut() {
            if let Some(release) = gate.release.take() {
                let _ = release.send(());
            }
            if gate.response.is_some() {
                *slot = None;
            }
        }
    }
}
async fn retain_sts_response(
    axum::extract::State(barrier): axum::extract::State<Arc<StsBarrier>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let selected = request.method() == axum::http::Method::POST
        && request.uri().path() == "/v1/s3/credentials";
    let response = next.run(request).await;
    if selected && response.status().is_success() {
        barrier.retain().await;
    }
    response
}

struct LiveFixture {
    postgres: Fixture,
    control: PgConnection,
    store: Arc<PostgresControlStore>,
    minio: Option<Minio>,
    filesystem_directory: Option<tempfile::TempDir>,
    filesystem_http: Option<FilesystemStorageHttp>,
    storage_bucket: String,
    storage_endpoint: String,
    standalone_storage: Option<StandaloneStorage>,
    standalone_publisher_storage: Option<StandaloneStorage>,
    setup: Setup,
    origin: String,
    resource: String,
    prefix: String,
    bearer: Zeroizing<String>,
    expires_at: u64,
    verifier: Arc<BrokerAccessVerifier>,
    realtime: RealtimeServerRuntime,
    web: Option<WebRuntime>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<(), std::io::Error>>,
    sts_barrier: Arc<StsBarrier>,
}
fn phase(name: &'static str) {
    if std::env::var_os("GRAPHIT_BROKER_FIXTURE_DIAGNOSTICS").is_some_and(|value| value == "1") {
        eprintln!("broker-hub-storage-fixture phase={name}");
    }
}
impl LiveFixture {
    async fn start(setup: Setup) -> Result<Self, Failure> {
        // An explicit alternative uses the same Broker SQL/JWT/HTTP owners and wire protocol.
        let filesystem = match std::env::var_os("GRAPHIT_BROKER_HUB_STORAGE_FIXTURE_BACKEND") {
            None => false,
            Some(value) if value == "minio" => false,
            Some(value) if value == "filesystem" => true,
            Some(_) => return Err(Failure::InvalidCommand),
        };
        if filesystem && setup.standalone {
            return Err(Failure::InvalidCommand);
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| Failure::Server)?;
        let origin = format!(
            "http://{}",
            listener.local_addr().map_err(|_| Failure::Server)?
        );
        let resource = format!("{origin}/v1");
        let prefix = "t".to_owned();
        phase("postgres-begin");
        let postgres = Fixture::new(true).await;
        phase("postgres-end-sql-begin");
        let mut control = postgres.connection().await;
        control.execute("CREATE ROLE hub_storage_owner LOGIN NOSUPERUSER PASSWORD 'fixture-owner'; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION hub_storage_owner; GRANT CONNECT,TEMP ON DATABASE postgres TO hub_storage_owner")
            .await.map_err(|_| Failure::Setup)?;
        let store = Arc::new(
            PostgresControlStore::open(config(&postgres)?, support::digester(), deadline())
                .await
                .map_err(|_| Failure::Setup)?,
        );
        grants(&mut control, &setup, &origin).await?;
        phase("sql-end-minio-begin");
        let minio = if filesystem {
            None
        } else {
            let mut minio = Minio::start().await;
            // Each fixture owns its MinIO process and private volume. Short names
            // leave room for the unchanged scoped policy under the real STS limit.
            let bucket = "hub";
            minio.admin(&["mb", &format!("fixture/{bucket}")]);
            let parent = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":[format!("arn:aws:s3:::{bucket}"),format!("arn:aws:s3:::{bucket}/*")]}]});
            let mut policy = tempfile::NamedTempFile::new().map_err(|_| Failure::Setup)?;
            serde_json::to_writer(&mut policy, &parent).map_err(|_| Failure::Setup)?;
            policy.flush().map_err(|_| Failure::Setup)?;
            minio.admin(&[
                "admin",
                "policy",
                "create",
                "fixture",
                "fixture-parent",
                policy.path().to_str().ok_or(Failure::Setup)?,
            ]);
            minio.admin(&["rb", &format!("fixture/{}", minio.bucket)]);
            minio.bucket = bucket.into();
            Some(minio)
        };
        let storage_bucket = minio
            .as_ref()
            .map_or_else(|| "hub".to_owned(), |s| s.bucket.clone());
        let storage_endpoint = minio
            .as_ref()
            .map_or_else(|| origin.clone(), |s| s.endpoint.clone());
        phase("minio-end-standalone-begin");
        let standalone_storage = if setup.standalone {
            Some(StandaloneStorage::create(
                minio.as_ref().ok_or(Failure::Setup)?,
                &setup.project_id,
                setup.standalone_catalog,
                false,
            )?)
        } else {
            None
        };
        let standalone_publisher_storage = if setup.standalone_catalog {
            Some(StandaloneStorage::create(
                minio.as_ref().ok_or(Failure::Setup)?,
                &setup.project_id,
                true,
                true,
            )?)
        } else {
            None
        };
        phase("minio-end-auth-begin");
        let mut filesystem_directory = None;
        let mut filesystem_http = None;
        let storage = if filesystem {
            let directory = tempfile::tempdir().map_err(|_| Failure::Setup)?;
            let mut pepper = Zeroizing::new(vec![0u8; 32]);
            getrandom::fill(pepper.as_mut()).map_err(|_| Failure::Setup)?;
            let issuer = FilesystemStorageIssuer::new(
                vec![
                    FilesystemStorageRoute::new(FilesystemStorageRouteConfig {
                        name: ROUTE.into(),
                        bucket: storage_bucket.clone(),
                        region: REGION.into(),
                        base_prefix: prefix.clone(),
                        endpoint: origin.clone(),
                        session_duration: Duration::from_secs(900),
                        token_bytes: n(65536),
                    })
                    .map_err(|_| Failure::Setup)?,
                ],
                pepper,
            )
            .map_err(|_| Failure::Setup)?;
            let service = Arc::new(
                StorageCredentialsService::new(vec![StorageIssuer::Filesystem(issuer)])
                    .map_err(|_| Failure::Setup)?,
            );
            let volume = Arc::new(
                FilesystemStore::open(FilesystemStoreConfig {
                    directory: directory.path().join("volume"),
                    bucket: storage_bucket.clone(),
                    max_object_bytes: std::num::NonZeroU64::new(1024 * 1024)
                        .ok_or(Failure::Setup)?,
                    metadata_bytes: n(8192),
                })
                .map_err(|_| Failure::Setup)?,
            );
            let gateways = service
                .filesystem_gateways(
                    vec![volume],
                    FilesystemGatewayConfig {
                        request_timeout: Duration::from_secs(10),
                        request_head_bytes: n(70000),
                    },
                )
                .map_err(|_| Failure::Setup)?;
            filesystem_http = Some(
                FilesystemStorageHttp::new(
                    gateways.into_iter().map(Arc::new).collect(),
                    Duration::from_secs(10),
                )
                .map_err(|_| Failure::Setup)?,
            );
            filesystem_directory = Some(directory);
            service
        } else {
            let minio = minio.as_ref().ok_or(Failure::Setup)?;
            let route = AwsStorageRoute::new(AwsStorageRouteConfig {
                name: ROUTE.into(),
                conditional_delete: false,
                region: REGION.into(),
                bucket: minio.bucket.clone(),
                base_prefix: prefix.clone(),
                s3_endpoint: Some(minio.endpoint.clone()),
                sts_endpoint: None,
                role_arn: "arn:aws:iam::123456789012:role/fixture".into(),
                session_name: "graphit-broker".into(),
                session_duration: Duration::from_secs(900),
                credential_source: AwsCredentialSource::StaticPair(
                    PrivateStaticCredentials::new(
                        minio.caller_key.clone(),
                        minio.caller_secret.clone(),
                    )
                    .map_err(|_| Failure::Setup)?,
                ),
                endpoint_transport: AwsEndpointTransport::LoopbackHttp,
            })
            .map_err(|_| Failure::Setup)?;
            Arc::new(
                StorageCredentialsService::new(vec![StorageIssuer::Aws(
                    AwsStorageIssuer::new(vec![route], Duration::from_secs(5))
                        .map_err(|_| Failure::Setup)?,
                )])
                .map_err(|_| Failure::Setup)?,
            )
        };
        let pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|_| Failure::Setup)?;
        let key = Zeroizing::new(pair.serialize_der());
        let issuer = Arc::new(
            BrokerAccessIssuer::new(&origin, API_AUDIENCE, "hub-storage-fixture", &key)
                .map_err(|_| Failure::Setup)?,
        );
        let verifier = Arc::new(
            BrokerAccessVerifier::new(
                &origin,
                API_AUDIENCE,
                Some(&resource),
                issuer.jwks(),
                n(8192),
            )
            .map_err(|_| Failure::Setup)?,
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Setup)?
            .as_secs();
        let expires_at = now.checked_add(ACCESS_TTL_SECONDS).ok_or(Failure::Setup)?;
        let bearer = Zeroizing::new(
            issuer
                .sign_access(
                    BrokerAccessTokenInput {
                        subject: SUBJECT,
                        client_id: CLIENT_ID,
                        resource: Some(&resource),
                        scope: SCOPE,
                        jti: "hub-storage-fixture-access",
                        issued_at: now,
                        expires_at,
                        preferred_username: None,
                        name: None,
                        email: None,
                        organization: None,
                        groups: &[],
                        roles: &[],
                    },
                    deadline(),
                )
                .map_err(|_| Failure::Setup)?,
        );
        verifier
            .verify(&bearer, &["fixture".into()], deadline())
            .map_err(|_| Failure::Setup)?;
        let required_scope = if setup.web.is_some() {
            "openid"
        } else {
            "fixture"
        };
        let inventory = broker_instance_inventory_router(
            store.clone(),
            verifier.clone(),
            BrokerPublishHttpConfig {
                required_scopes: vec![required_scope.into()],
                grants_json_bytes: n(65536),
                body_bytes: n(65536),
                request_timeout: Duration::from_secs(10),
            },
            BrokerOwnReadHttpConfig {
                required_scopes: vec![required_scope.into()],
                grants_json_bytes: n(65536),
                inventory_json_bytes: n(65536),
                request_timeout: Duration::from_secs(10),
            },
        )
        .map_err(|_| Failure::Setup)?;
        let catalog = broker_presence::hub_catalog_router(
            store.clone(),
            verifier.clone(),
            Arc::new(broker_storage::HubCatalogReader::new(
                storage.clone(),
                Vec::new(),
                n(65536),
            )),
            broker_presence::HubCatalogHttpConfig {
                audience: API_AUDIENCE.into(),
                identity_json_bytes: n(65536),
                grants_json_bytes: n(65536),
                default_route: ROUTE.into(),
                query_bytes: n(8192),
                request_timeout: Duration::from_secs(10),
            },
        )
        .map_err(|_| Failure::Setup)?;
        let credentials = storage_credentials_router(
            store.clone(),
            verifier.clone(),
            Some(storage),
            BrokerStorageCredentialsHttpConfig {
                required_scopes: vec![required_scope.into()],
                grants_json_bytes: n(65536),
                default_route: ROUTE.into(),
                body_bytes: n(8192),
                request_timeout: Duration::from_secs(10),
                enabled: true,
            },
            LocalStorageCredentialsHttpConfig {
                required_scopes: vec![required_scope.into()],
                audience: API_AUDIENCE.into(),
                identity_json_bytes: n(65536),
                grants_json_bytes: n(65536),
                default_route: ROUTE.into(),
                body_bytes: n(8192),
                request_timeout: Duration::from_secs(10),
                enabled: true,
            },
        )
        .map_err(|_| Failure::Setup)?;
        let realtime = RealtimeServerRuntime::new(Duration::from_secs(30), n(32))
            .map_err(|_| Failure::Setup)?;
        let realtime_router = broker_realtime_router(
            store.clone(),
            verifier.clone(),
            RealtimeHttpConfig {
                required_scopes: vec![required_scope.into()],
                grants_json_bytes: n(65536),
                inventory_json_bytes: n(65536),
                command_bytes: n(65536),
                outbound_bytes: n(65536),
                operation_timeout: Duration::from_secs(10),
            },
            &realtime,
        )
        .map_err(|_| Failure::Setup)?;
        let project_access = broker_project_authorization_router(
            store.clone(),
            verifier.clone(),
            BrokerProjectAuthorizationHttpConfig {
                required_scopes: vec![required_scope.into()],
                grants_json_bytes: n(65536),
                body_bytes: n(8192),
                request_timeout: Duration::from_secs(10),
            },
        )
        .map_err(|_| Failure::Setup)?;
        let (authentication, web) = match setup.web {
            Some(_) => {
                let (router, runtime) = WebRuntime::prepare(
                    store.clone(),
                    &mut control,
                    issuer,
                    verifier.clone(),
                    &origin,
                    &resource,
                    &setup,
                )
                .await?;
                (router, Some(runtime))
            }
            None => {
                let broker = json!({"version":"1","issuer":origin,"authentication":{"type":"oidc","issuer":origin,
            "client_id":CLIENT_ID,"scopes":SCOPE.split(' ').collect::<Vec<_>>(),"audiences":[API_AUDIENCE],
            "mcp_resources":[resource],"access_token_audience":API_AUDIENCE,"redirect_uri_path":REDIRECT}});
                // The existing Native warm-verification shape, with no login/refresh route implementation.
                let oidc = json!({"issuer":origin,"authorization_endpoint":format!("{origin}/authorize"),
            "token_endpoint":format!("{origin}/token"),"jwks_uri":format!("{origin}/jwks"),
            "grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],
            "token_endpoint_auth_methods_supported":["none"],"id_token_signing_alg_values_supported":["EdDSA"]});
                let keys = serde_json::to_value(issuer.jwks()).map_err(|_| Failure::Setup)?;
                let router = axum::Router::new()
                    .route(
                        "/.well-known/graphit-broker",
                        get(move || {
                            let v = broker.clone();
                            async move { Json(v) }
                        }),
                    )
                    .route(
                        "/.well-known/openid-configuration",
                        get(move || {
                            let v = oidc.clone();
                            async move { Json(v) }
                        }),
                    )
                    .route(
                        "/jwks",
                        get(move || {
                            let v = keys.clone();
                            async move { Json(v) }
                        }),
                    );
                (router, None)
            }
        };
        let sts_barrier = Arc::new(StsBarrier::default());
        let router = inventory
            .reset_fallback()
            .merge(credentials)
            .reset_fallback()
            .merge(catalog)
            .merge(realtime_router)
            .reset_fallback()
            .merge(project_access)
            .merge(authentication)
            .merge(
                filesystem_http
                    .as_ref()
                    .map_or_else(axum::Router::new, FilesystemStorageHttp::router),
            )
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&sts_barrier),
                retain_sts_response,
            ));
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        phase("auth-end-ready");
        Ok(Self {
            postgres,
            control,
            store,
            minio,
            filesystem_directory,
            filesystem_http,
            storage_bucket,
            storage_endpoint,
            standalone_storage,
            standalone_publisher_storage,
            setup,
            origin,
            resource,
            prefix,
            bearer,
            expires_at,
            verifier,
            realtime,
            web,
            stop,
            server,
            sts_barrier,
        })
    }
    fn emit_ready(&self, output: &mut impl Write) -> Result<(), Failure> {
        self.verifier
            .verify(&self.bearer, &["fixture".into()], deadline())
            .map_err(|_| Failure::Setup)?;
        emit(
            output,
            &Ready {
                event: "ready",
                endpoint: &self.origin,
                issuer: &self.origin,
                api_audience: API_AUDIENCE,
                resource: &self.resource,
                client_id: CLIENT_ID,
                subject: SUBJECT,
                scope: SCOPE,
                redirect_uri_path: REDIRECT,
                expires_at: self.expires_at,
                access_bearer: &self.bearer,
                web: self.web.as_ref().map(WebRuntime::ready),
                web_second: self
                    .web
                    .as_ref()
                    .and_then(|web| web.second.as_ref())
                    .map(WebIdentity::ready),
                standalone_storage: self
                    .standalone_storage
                    .as_ref()
                    .zip(self.minio.as_ref())
                    .map(|(s, minio)| s.ready(minio)),
                standalone_publisher_storage: self
                    .standalone_publisher_storage
                    .as_ref()
                    .zip(self.minio.as_ref())
                    .map(|(s, minio)| s.ready(minio)),
                project_id: &self.setup.project_id,
                second_project_id: self.setup.second_project_id.as_deref(),
                bucket: &self.storage_bucket,
                region: REGION,
                storage_endpoint: &self.storage_endpoint,
                prefix: &self.prefix,
            },
        )
    }
    async fn shutdown(self) -> Result<(), Failure> {
        let Self {
            postgres,
            control,
            store,
            mut minio,
            filesystem_directory,
            filesystem_http,
            realtime,
            web,
            stop,
            mut server,
            sts_barrier,
            ..
        } = self;
        if let Some(web) = &web {
            web.local.stop_admission();
        }
        sts_barrier.release().await;
        let filesystem_closed = match &filesystem_http {
            Some(http) => http
                .shutdown(deadline())
                .await
                .map_err(|_| Failure::Shutdown),
            None => Ok(()),
        };
        let _ = stop.send(());
        phase("shutdown-now-begin");
        let realtime = realtime.shutdown().await.map_err(|_| Failure::Shutdown);
        phase("shutdown-now-end-http-begin");
        let served = match tokio::time::timeout(Duration::from_secs(3), &mut server).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(_) => Err(Failure::Shutdown),
            Err(_) => {
                server.abort();
                let _ = server.await;
                Err(Failure::Shutdown)
            }
        };
        let filesystem_joined = match &filesystem_http {
            Some(http) => http.join_closed().await.map_err(|_| Failure::Shutdown),
            None => Ok(()),
        };
        drop(filesystem_http);
        drop(filesystem_directory);
        if let Some(web) = &web {
            web.local.close().await;
        }
        phase("shutdown-http-end-sql-begin");
        let sql = store
            .shutdown(deadline())
            .await
            .map_err(|_| Failure::Shutdown);
        let connection = control.close().await.map_err(|_| Failure::Shutdown);
        drop(store);
        phase("shutdown-sql-end-postgres-begin");
        let pg = postgres.shutdown().map_err(|_| Failure::Shutdown);
        phase("shutdown-postgres-end-minio-begin");
        let s3 = match &mut minio {
            Some(minio) => minio.shutdown().map_err(|_| Failure::Shutdown),
            None => Ok(()),
        };
        phase("shutdown-minio-end");
        realtime
            .and(served)
            .and(sql)
            .and(connection)
            .and(pg)
            .and(s3)
            .and(filesystem_closed)
            .and(filesystem_joined)
    }
}
async fn run(input: &mut impl BufRead, output: &mut impl Write) -> Result<(), Failure> {
    let Some(command) = read_command(input)? else {
        return Ok(());
    };
    let setup = command.setup()?;
    let fixture = LiveFixture::start(setup).await?;
    let mut explicit_shutdown = false;
    let result = async {
        fixture.emit_ready(output)?;
        loop {
            let command = match read_command(input)? {
                Some(Command::HoldSts {}) => {
                    fixture.sts_barrier.hold().await?;
                    "hold_sts"
                }
                Some(Command::AwaitSts {}) => {
                    fixture.sts_barrier.await_entered().await?;
                    "await_sts"
                }
                Some(Command::ReleaseSts {}) => {
                    fixture.sts_barrier.release().await;
                    "release_sts"
                }
                Some(Command::Shutdown {}) => {
                    explicit_shutdown = true;
                    break;
                }
                Some(Command::Start { .. } | Command::StartWeb { .. }) => {
                    return Err(Failure::InvalidCommand);
                }
                None => break,
            };
            emit(output, &json!({"event":"ack","command":command,"ok":true}))?;
        }
        Ok(())
    }
    .await;
    let stopped = fixture.shutdown().await;
    result.and(stopped)?;
    if explicit_shutdown {
        emit(
            output,
            &json!({"event":"ack","command":"shutdown","ok":true}),
        )?;
    }
    Ok(())
}
#[tokio::main(worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|panic| {
        if !std::env::var_os("GRAPHIT_BROKER_FIXTURE_DIAGNOSTICS").is_some_and(|value| value == "1")
        {
            return;
        }
        if let Some(location) = panic.location() {
            let source = if location
                .file()
                .ends_with("broker-control/tests/support/mod.rs")
            {
                "crates/broker-control/tests/support/mod.rs"
            } else if location
                .file()
                .ends_with("broker-storage/tests/support_aws/mod.rs")
            {
                "crates/broker-storage/tests/support_aws/mod.rs"
            } else if location.file().ends_with("hub_storage_fixture.rs") {
                "crates/broker-presence/examples/hub_storage_fixture.rs"
            } else {
                "external-fixture-dependency"
            };
            eprintln!(
                "broker-hub-storage-fixture panic_source={source} line={} column={}",
                location.line(),
                location.column()
            );
        }
    }));
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    match AssertUnwindSafe(run(&mut input, &mut output))
        .catch_unwind()
        .await
    {
        Ok(Ok(())) => std::process::ExitCode::SUCCESS,
        Ok(Err(error)) => {
            eprintln!("{}", error.message());
            std::process::ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("Hub storage fixture failed");
            std::process::ExitCode::FAILURE
        }
    }
}
