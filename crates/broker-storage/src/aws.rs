use crate::{
    fault::{CATALOG_CREDENTIALS, FaultKind, FaultStage, StorageFault},
    issued::{IssuedStorageCredentials, StorageIssueError},
};
use aws_config::{SdkConfig, retry::RetryConfig, timeout::TimeoutConfig};
use aws_sdk_sts::{
    Client,
    config::{BehaviorVersion, Credentials, ProvideCredentials, Region, SharedCredentialsProvider},
    operation::assume_role::builders::AssumeRoleFluentBuilder,
    primitives::DateTimeFormat,
};
use aws_smithy_async::{rt::sleep::default_async_sleep, time::SharedTimeSource};
use aws_smithy_runtime::expiring_cache::ExpiringCache;
use broker_control::{StorageGrant, StorageOperation};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::OnceCell;
use url::{Host, Url};
use zeroize::Zeroizing;
/// How long before its session expires the catalog asks STS for the next one.
const CATALOG_REFRESH: Duration = Duration::from_secs(300);
const OPERATIONS: [StorageOperation; 4] = [
    StorageOperation::Read,
    StorageOperation::Write,
    StorageOperation::Publish,
    StorageOperation::Delete,
];
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AwsEndpointTransport {
    HttpsOnly,
    LoopbackHttp,
}
/// An indivisible configured server pair, never a caller's bearer.
pub struct PrivateStaticCredentials {
    key: Zeroizing<String>,
    secret: Zeroizing<String>,
}
impl PrivateStaticCredentials {
    pub fn new(
        key: Zeroizing<String>,
        secret: Zeroizing<String>,
    ) -> Result<Self, StorageIssueError> {
        if key.is_empty() || secret.is_empty() {
            return Err(StorageIssueError::InvalidConfiguration);
        }
        Ok(Self { key, secret })
    }
}
impl fmt::Debug for PrivateStaticCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateStaticCredentials([REDACTED])")
    }
}
pub enum AwsCredentialSource {
    DefaultChain,
    StaticPair(PrivateStaticCredentials),
}
impl fmt::Debug for AwsCredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsCredentialSource([REDACTED])")
    }
}
/// Required server fields. Active defaults belong to the server compositor.
pub struct AwsStorageRouteConfig {
    pub name: String,
    pub region: String,
    pub bucket: String,
    pub base_prefix: String,
    /// Whether this configured backend atomically enforces If-Match on DELETE.
    pub conditional_delete: bool,
    pub s3_endpoint: Option<String>,
    pub sts_endpoint: Option<String>,
    pub role_arn: String,
    pub session_name: String,
    pub session_duration: Duration,
    pub credential_source: AwsCredentialSource,
    pub endpoint_transport: AwsEndpointTransport,
}
impl fmt::Debug for AwsStorageRouteConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsStorageRouteConfig([REDACTED])")
    }
}
pub struct AwsStorageRoute {
    config: AwsStorageRouteConfig,
    sdk: OnceCell<aws_config::SdkConfig>,
    catalog: OnceCell<object_store::aws::AmazonS3>,
}
impl fmt::Debug for AwsStorageRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsStorageRoute([REDACTED])")
    }
}
fn safe_segment(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}
fn safe_prefix(s: &str) -> bool {
    !s.is_empty() && s.split('/').all(safe_segment)
}
fn endpoint(s: &str, transport: AwsEndpointTransport) -> bool {
    let Ok(url) = Url::parse(s) else {
        return false;
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host().is_none()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    if url.scheme() == "https" {
        return true;
    }
    transport == AwsEndpointTransport::LoopbackHttp
        && url.scheme() == "http"
        && match url.host() {
            Some(Host::Domain(host)) => host == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        }
}
impl AwsStorageRoute {
    pub fn new(mut config: AwsStorageRouteConfig) -> Result<Self, StorageIssueError> {
        let seconds = config.session_duration.as_secs();
        config.base_prefix = config.base_prefix.trim().trim_matches('/').into();
        config.session_name = config.session_name.trim().into();
        if !safe_segment(&config.name)
            || !safe_segment(&config.bucket)
            || !safe_prefix(&config.base_prefix)
            || config.base_prefix.len() > 1024
            || config.region.is_empty()
            || !config
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !(20..=2048).contains(&config.role_arn.len())
            || !config.role_arn.starts_with("arn:")
            || config
                .role_arn
                .bytes()
                .any(|b| !b.is_ascii() || b.is_ascii_whitespace())
            || !(2..=64).contains(&config.session_name.len())
            || !config
                .session_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
            || !(900..=43200).contains(&seconds)
            || config.session_duration.subsec_nanos() != 0
            || config
                .s3_endpoint
                .as_deref()
                .is_some_and(|s| !endpoint(s, config.endpoint_transport))
            || config
                .sts_endpoint
                .as_deref()
                .is_some_and(|s| !endpoint(s, config.endpoint_transport))
        {
            return Err(StorageIssueError::InvalidConfiguration);
        }
        Ok(Self {
            config,
            sdk: OnceCell::new(),
            catalog: OnceCell::new(),
        })
    }
    /// The route's base identity, which only assumes `role_arn`: the configured pair, or the
    /// SDK default chain (task role, instance profile, environment), loaded once.
    async fn base_credentials(&self) -> Result<SharedCredentialsProvider, StorageIssueError> {
        let cfg = &self.config;
        match &cfg.credential_source {
            AwsCredentialSource::StaticPair(pair) => {
                Ok(SharedCredentialsProvider::new(Credentials::new(
                    pair.key.as_str(),
                    pair.secret.as_str(),
                    None,
                    None,
                    "broker-static-pair",
                )))
            }
            AwsCredentialSource::DefaultChain => self
                .sdk
                .get_or_init(|| {
                    aws_config::defaults(BehaviorVersion::v2026_01_12())
                        .region(Region::new(cfg.region.clone()))
                        .load()
                })
                .await
                .credentials_provider()
                .ok_or(StorageIssueError::Provider),
        }
    }
    /// STS settings for assuming `role_arn`, shared by client issuance and the catalog: the
    /// route's region, endpoint and the given base identity and timeout. Nothing comes from
    /// the environment or profiles, so neither can redirect the role's endpoint.
    fn sts_config(&self, credentials: SharedCredentialsProvider, timeout: Duration) -> SdkConfig {
        let cfg = &self.config;
        let mut builder = SdkConfig::builder()
            .behavior_version(BehaviorVersion::v2026_01_12())
            .region(Region::new(cfg.region.clone()))
            .credentials_provider(credentials)
            .retry_config(RetryConfig::standard())
            .timeout_config(
                TimeoutConfig::builder()
                    .operation_timeout(timeout)
                    .operation_attempt_timeout(timeout)
                    .connect_timeout(timeout)
                    .build(),
            )
            .time_source(SharedTimeSource::default());
        builder.set_sleep_impl(default_async_sleep());
        builder.set_endpoint_url(
            cfg.sts_endpoint
                .as_ref()
                .or(cfg.s3_endpoint.as_ref())
                .cloned(),
        );
        builder.build()
    }
    /// The AssumeRole request on `role_arn`, as client issuance and the catalog both send it.
    fn assume_role(
        &self,
        sts: &SdkConfig,
        session_name: String,
        policy: String,
    ) -> Result<AssumeRoleFluentBuilder, StorageIssueError> {
        let cfg = &self.config;
        Ok(Client::new(sts)
            .assume_role()
            .role_arn(&cfg.role_arn)
            .role_session_name(session_name)
            .duration_seconds(
                i32::try_from(cfg.session_duration.as_secs())
                    .map_err(|_| StorageIssueError::InvalidConfiguration)?,
            )
            .policy(policy))
    }
}
pub struct AwsStorageIssuer {
    routes: BTreeMap<String, AwsStorageRoute>,
    timeout: Duration,
}
impl fmt::Debug for AwsStorageIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsStorageIssuer([REDACTED])")
    }
}
impl AwsStorageIssuer {
    pub(crate) fn route_names(&self) -> impl Iterator<Item = &str> {
        self.routes.keys().map(String::as_str)
    }

    pub fn new(
        routes: Vec<AwsStorageRoute>,
        request_timeout: Duration,
    ) -> Result<Self, StorageIssueError> {
        if request_timeout.is_zero()
            || Instant::now().checked_add(request_timeout).is_none()
            || routes.is_empty()
        {
            return Err(StorageIssueError::InvalidConfiguration);
        }
        let mut named = BTreeMap::new();
        for route in routes {
            let name = route.config.name.clone();
            if named.insert(name, route).is_some() {
                return Err(StorageIssueError::InvalidConfiguration);
            }
        }
        Ok(Self {
            routes: named,
            timeout: request_timeout,
        })
    }
    /// Consume an actual current grant obtained from the SQL admission factory.
    /// ~~~no_run
    /// async fn issue(
    ///     issuer: &broker_storage::AwsStorageIssuer,
    ///     grant: &broker_control::StorageGrant,
    /// ) -> Result<(), broker_storage::StorageIssueError> {
    ///     grant.check()?;
    ///     let credentials = issuer.issue(grant).await?;
    ///     assert!(!credentials.session_token().is_empty());
    ///     Ok(())
    /// }
    /// ~~~
    pub async fn issue(
        &self,
        grant: &StorageGrant,
    ) -> Result<IssuedStorageCredentials, StorageIssueError> {
        grant.check()?;
        let end = grant.request_deadline().min(
            Instant::now()
                .checked_add(self.timeout)
                .ok_or(StorageIssueError::InvalidConfiguration)?,
        );
        let result = async {
            let route = self
                .routes
                .get(&grant.route)
                .ok_or(StorageIssueError::RouteUnavailable)?;
            let access: [Vec<String>; 4] =
                std::array::from_fn(|i| grant.prefixes(OPERATIONS[i]).to_vec());
            let policy = policy(&route.config, &access)?;
            let name = session_name(&route.config.session_name, &grant.subject);
            grant.check()?;
            let network = tokio::time::timeout_at(end.into(), async {
                let cfg = &route.config;
                // The base identity is resolved once per issuance, inside its deadline.
                let base = route
                    .base_credentials()
                    .await?
                    .provide_credentials()
                    .await
                    .map_err(|_| StorageIssueError::Provider)?;
                grant.check()?;
                let remaining = end
                    .checked_duration_since(Instant::now())
                    .ok_or(StorageIssueError::Deadline)?;
                let sts = route.sts_config(SharedCredentialsProvider::new(base), remaining);
                grant.check()?;
                let output = route
                    .assume_role(&sts, name, policy)?
                    .send()
                    .await
                    .map_err(|e| match StorageFault::assume_role(&e).kind {
                        FaultKind::Timeout => StorageIssueError::Deadline,
                        FaultKind::Forbidden => StorageIssueError::Forbidden,
                        _ => StorageIssueError::Sdk,
                    })?;
                grant.check()?;
                let credentials = output
                    .credentials()
                    .ok_or(StorageIssueError::InvalidResponse)?;
                issued(cfg, grant, credentials)
            })
            .await;
            network.map_err(|_| StorageIssueError::Deadline)?
        }
        .await;
        grant.check()?;
        if Instant::now() >= end {
            return Err(StorageIssueError::Deadline);
        }
        result
    }
}
fn session_name(base: &str, subject: &str) -> String {
    let hash = Sha256::digest(subject.as_bytes());
    let suffix: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
    let base = base.trim().trim_matches(['-', '_']);
    let base = &base[..base.len().min(47)];
    format!("{base}-{suffix}")
}
fn policy(
    cfg: &AwsStorageRouteConfig,
    access: &[Vec<String>; 4],
) -> Result<String, StorageIssueError> {
    let mut permissions: BTreeMap<String, (bool, BTreeSet<&str>)> = BTreeMap::new();
    for (operation, roots) in OPERATIONS.iter().zip(access) {
        for root in roots {
            if !safe_prefix(root) {
                return Err(StorageIssueError::InvalidConfiguration);
            }
            let prefix = format!("{}/{root}", cfg.base_prefix);
            if prefix.len() > 1024 {
                return Err(StorageIssueError::InvalidConfiguration);
            }
            let entry = permissions.entry(prefix).or_default();
            let actions: &[&str] = match operation {
                StorageOperation::Read => &["s3:GetObject"],
                StorageOperation::Write => &[
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts",
                ],
                StorageOperation::Publish => &[
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts",
                ],
                StorageOperation::Delete => &["s3:DeleteObject"],
            };
            entry.0 |= *operation != StorageOperation::Delete;
            entry.1.extend(actions.iter().copied());
        }
    }
    if permissions.is_empty() {
        return Err(StorageIssueError::Forbidden);
    }
    let bucket = format!("arn:aws:s3:::{}", cfg.bucket);
    let mut statements =
        vec![json!({"Effect":"Allow","Action":["s3:GetBucketLocation"],"Resource":[&bucket]})];
    let mut listing = BTreeSet::new();
    let mut objects: BTreeMap<Vec<&str>, BTreeSet<String>> = BTreeMap::new();
    for (prefix, (list, actions)) in &permissions {
        let mut list = *list;
        let mut actions = actions.clone();
        // An ancestor's exact root plus /* already covers this descendant.
        // Keep only additional actions here; never coalesce sibling prefixes.
        for (ancestor, (ancestor_list, ancestor_actions)) in &permissions {
            if ancestor == prefix {
                break;
            }
            if prefix
                .strip_prefix(ancestor.as_str())
                .is_some_and(|suffix| suffix.starts_with('/'))
            {
                list &= !*ancestor_list;
                actions.retain(|action| !ancestor_actions.contains(action));
            }
        }
        if list {
            listing.insert(prefix.clone());
            listing.insert(format!("{prefix}/*"));
        }
        if !actions.is_empty() {
            let resources = objects.entry(actions.into_iter().collect()).or_default();
            resources.insert(format!("{bucket}/{prefix}"));
            resources.insert(format!("{bucket}/{prefix}/*"));
        }
    }
    if !listing.is_empty() {
        statements.push(json!({"Effect":"Allow","Action":["s3:ListBucket"],"Resource":[&bucket],"Condition":{"StringLike":{"s3:prefix":listing}}}));
    }
    for (actions, resources) in objects {
        statements.push(json!({"Effect":"Allow","Action":actions,"Resource":resources}));
    }
    let bytes = serde_json::to_vec(&json!({"Version":"2012-10-17","Statement":statements}))
        .map_err(|_| StorageIssueError::InvalidConfiguration)?;
    if bytes.len() > 2048 {
        return Err(StorageIssueError::PolicyTooLarge);
    }
    String::from_utf8(bytes).map_err(|_| StorageIssueError::InvalidConfiguration)
}
fn issued(
    cfg: &AwsStorageRouteConfig,
    grant: &StorageGrant,
    credentials: &aws_sdk_sts::types::Credentials,
) -> Result<IssuedStorageCredentials, StorageIssueError> {
    grant.check()?;
    let key = credentials.access_key_id();
    let secret = credentials.secret_access_key();
    let token = credentials.session_token();
    let (expiry, expires_at) = validated_credentials_expiry(credentials)?;
    let result = IssuedStorageCredentials {
        key: Zeroizing::new(key.into()),
        secret: Zeroizing::new(secret.into()),
        token: Zeroizing::new(token.into()),
        expires_at,
        expiry,
        bucket: cfg.bucket.clone(),
        region: cfg.region.clone(),
        endpoint: cfg.s3_endpoint.clone(),
        conditional_delete: cfg.conditional_delete,
        base_prefix: cfg.base_prefix.clone(),
        project_id: grant.scope.project_id().unwrap_or_default().into(),
        revision: grant.revision,
    };
    grant.check()?;
    Ok(result)
}
fn validated_credentials_expiry(
    credentials: &aws_sdk_sts::types::Credentials,
) -> Result<(SystemTime, String), StorageIssueError> {
    let key = credentials.access_key_id();
    let secret = credentials.secret_access_key();
    let token = credentials.session_token();
    if key.is_empty() || secret.is_empty() || token.is_empty() {
        return Err(StorageIssueError::InvalidResponse);
    }
    let exp = credentials.expiration();
    let seconds = u64::try_from(exp.secs()).map_err(|_| StorageIssueError::InvalidResponse)?;
    let expiry = UNIX_EPOCH
        .checked_add(Duration::new(seconds, exp.subsec_nanos()))
        .ok_or(StorageIssueError::InvalidResponse)?;
    if expiry <= SystemTime::now() {
        return Err(StorageIssueError::InvalidResponse);
    }
    let expires_at = exp
        .fmt(DateTimeFormat::DateTime)
        .map_err(|_| StorageIssueError::InvalidResponse)?;
    Ok((expiry, expires_at))
}
/// The catalog's session policy: list and read under the route's base prefix, nothing else.
fn catalog_policy(cfg: &AwsStorageRouteConfig) -> Result<String, StorageIssueError> {
    let bucket = format!("arn:aws:s3:::{}", cfg.bucket);
    let objects = format!("{}/*", cfg.base_prefix);
    let bytes = serde_json::to_vec(&json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["s3:ListBucket"],"Resource":[&bucket],"Condition":{"StringLike":{"s3:prefix":[&objects]}}},
        {"Effect":"Allow","Action":["s3:GetObject"],"Resource":[format!("{bucket}/{objects}")]},
    ]}))
    .map_err(|_| StorageIssueError::InvalidConfiguration)?;
    if bytes.len() > 2048 {
        return Err(StorageIssueError::PolicyTooLarge);
    }
    String::from_utf8(bytes).map_err(|_| StorageIssueError::InvalidConfiguration)
}
/// The catalog's role session name: the route's session name with `-catalog`, within 64 bytes.
fn catalog_session_name(base: &str) -> String {
    let base = base.trim().trim_matches(['-', '_']);
    format!("{}-catalog", &base[..base.len().min(56)])
}
impl AwsStorageIssuer {
    /// The route's read-only catalog store. It reads with `role_arn`'s sessions, never with
    /// the base identity, so that identity needs only `sts:AssumeRole` on the role.
    pub(crate) async fn catalog(
        &self,
        route: &str,
    ) -> Result<(&object_store::aws::AmazonS3, &str), StorageIssueError> {
        let route = self
            .routes
            .get(route)
            .ok_or(StorageIssueError::RouteUnavailable)?;
        let store = route
            .catalog
            .get_or_try_init(|| async {
                use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};
                let cfg = &route.config;
                let sts = route.sts_config(route.base_credentials().await?, self.timeout);
                let request = route.assume_role(
                    &sts,
                    catalog_session_name(&cfg.session_name),
                    catalog_policy(cfg)?,
                )?;
                let mut builder = AmazonS3Builder::new()
                    .with_bucket_name(&cfg.bucket)
                    .with_region(&cfg.region)
                    .with_credentials(Arc::new(CatalogCredentials {
                        request,
                        sessions: ExpiringCache::new(CATALOG_REFRESH),
                    }))
                    .with_client_options(ClientOptions::new().with_timeout(self.timeout))
                    .with_retry(RetryConfig {
                        retry_timeout: self.timeout,
                        ..RetryConfig::default()
                    });
                if let Some(endpoint) = &cfg.s3_endpoint {
                    builder = builder
                        .with_endpoint(endpoint)
                        .with_virtual_hosted_style_request(false);
                }
                builder
                    .with_allow_http(cfg.endpoint_transport == AwsEndpointTransport::LoopbackHttp)
                    .build()
                    .map_err(|_| StorageIssueError::InvalidConfiguration)
            })
            .await?;
        Ok((store, &route.config.base_prefix))
    }
}
/// The role's sessions for the catalog, from the same AssumeRole request client issuance
/// sends, kept in the SDK's expiring cache until [`CATALOG_REFRESH`] before they expire.
/// (The SDK's `AssumeRoleProvider` refuses S3-compatible STS answers such as MinIO's, whose
/// assumed-role user has no ARN.)
struct CatalogCredentials {
    request: AssumeRoleFluentBuilder,
    sessions: ExpiringCache<Arc<object_store::aws::AwsCredential>, StorageFault>,
}
impl fmt::Debug for CatalogCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CatalogCredentials([REDACTED])")
    }
}
#[async_trait::async_trait]
impl object_store::CredentialProvider for CatalogCredentials {
    type Credential = object_store::aws::AwsCredential;
    async fn get_credential(&self) -> object_store::Result<Arc<Self::Credential>> {
        if let Some(session) = self
            .sessions
            .yield_or_clear_if_expired(SystemTime::now())
            .await
        {
            return Ok(session);
        }
        self.sessions
            .get_or_load(|| async {
                let output = self
                    .request
                    .clone()
                    .send()
                    .await
                    .map_err(|e| StorageFault::assume_role(&e))?;
                let invalid = || StorageFault::new(FaultKind::Unavailable, FaultStage::AssumeRole);
                let session = output.credentials().ok_or_else(invalid)?;
                let (expiry, _) = validated_credentials_expiry(session).map_err(|_| invalid())?;
                let credential = object_store::aws::AwsCredential {
                    key_id: session.access_key_id().to_owned(),
                    secret_key: session.secret_access_key().to_owned(),
                    token: Some(session.session_token().to_owned()),
                };
                Ok((Arc::new(credential), expiry))
            })
            .await
            .map_err(|fault| object_store::Error::Generic {
                store: CATALOG_CREDENTIALS,
                source: Box::new(fault),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> AwsStorageRouteConfig {
        AwsStorageRouteConfig {
            name: "primary".into(),
            region: "us-east-1".into(),
            bucket: "bucket".into(),
            base_prefix: "tenant".into(),
            conditional_delete: false,
            s3_endpoint: None,
            sts_endpoint: None,
            role_arn: "arn:aws:iam::123456789012:role/broker".into(),
            session_name: "graphit-broker".into(),
            session_duration: Duration::from_secs(3600),
            credential_source: AwsCredentialSource::DefaultChain,
            endpoint_transport: AwsEndpointTransport::HttpsOnly,
        }
    }
    #[test]
    fn explicit_transport_and_required_configuration() {
        assert!(AwsStorageRoute::new(config()).is_ok());
        let mut trimmed = config();
        trimmed.session_name = "  graphit-broker  ".into();
        let route = AwsStorageRoute::new(trimmed).unwrap();
        assert_eq!(route.config.session_name, "graphit-broker");
        for url in [
            "http://127.0.0.1:9000",
            "http://localhost:9000",
            "http://[::1]:9000",
        ] {
            assert!(!endpoint(url, AwsEndpointTransport::HttpsOnly));
            assert!(endpoint(url, AwsEndpointTransport::LoopbackHttp));
        }
        for url in [
            "http://remote.example",
            "https://user:password@remote.example",
            "ftp://127.0.0.1",
            "/relative",
            "http://127.0.0.1/?token=secret",
        ] {
            assert!(!endpoint(url, AwsEndpointTransport::LoopbackHttp));
        }
        for duration in [899, 43201] {
            let mut cfg = config();
            cfg.session_duration = Duration::from_secs(duration);
            assert!(AwsStorageRoute::new(cfg).is_err());
        }
        assert!(
            PrivateStaticCredentials::new(
                Zeroizing::new(String::new()),
                Zeroizing::new("secret".into())
            )
            .is_err()
        );
    }
    #[test]
    fn policy_is_literal_bounded_and_actions_follow_each_operation() {
        let cfg = config();
        let root = "v1/projects/01D39ZY06FGSCTVN4T2V9PKHFZ/artifacts".to_string();
        let mut access: [Vec<String>; 4] = std::array::from_fn(|_| vec![]);
        assert_eq!(
            policy(&cfg, &access).unwrap_err(),
            StorageIssueError::Forbidden
        );
        for (i, action) in [
            (0, "s3:GetObject"),
            (1, "s3:PutObject"),
            (2, "s3:DeleteObject"),
            (3, "s3:DeleteObject"),
        ] {
            access = std::array::from_fn(|_| vec![]);
            access[i] = vec![root.clone()];
            let value: serde_json::Value =
                serde_json::from_str(&policy(&cfg, &access).unwrap()).unwrap();
            assert!(
                value["Statement"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["Action"].as_array().unwrap().iter().any(|a| a == action))
            );
        }
        access[3] = vec![format!("{root}/*")];
        assert_eq!(
            policy(&cfg, &access).unwrap_err(),
            StorageIssueError::InvalidConfiguration
        );
        access[3] = (0..20).map(|i| format!("{root}/namespace-{i}")).collect();
        assert_eq!(
            policy(&cfg, &access).unwrap_err(),
            StorageIssueError::PolicyTooLarge
        );
        let name = session_name(&"x".repeat(64), "issuer|subject");
        assert_eq!(name.len(), 64);
        assert_eq!(name, session_name(&"x".repeat(64), "issuer|subject"));
    }
    #[test]
    fn hub_metadata_policy_omits_inherited_actions_without_widening_staging_delete() {
        let id = "01D39ZY06FGSCTVN4T2V9PKHFZ";
        let mut cfg = config();
        cfg.bucket = "graphit-sts-0123456789ab".into();
        cfg.base_prefix = format!("tenant/{id}");
        let roots: Vec<_> = ["registry", "artifacts", "hub/metadata"]
            .map(|suffix| format!("v1/projects/{id}/{suffix}"))
            .into();
        let staging = format!("{}/staging", roots[1]);
        let access = [
            roots.clone(),
            roots.iter().cloned().chain([staging.clone()]).collect(),
            vec![],
            vec![staging.clone()],
        ];
        let encoded = policy(&cfg, &access).expect("real Hub publication grants fit STS policy");
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let statements = value["Statement"].as_array().unwrap();
        let object_prefix = format!("arn:aws:s3:::{}/{}", cfg.bucket, cfg.base_prefix);
        let deletes = statements
            .iter()
            .find(|s| {
                s["Action"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == "s3:DeleteObject")
            })
            .unwrap();
        assert_eq!(deletes["Action"], json!(["s3:DeleteObject"]));
        assert_eq!(
            deletes["Resource"],
            json!([
                format!("{object_prefix}/{staging}"),
                format!("{object_prefix}/{staging}/*")
            ])
        );
        let writes = statements
            .iter()
            .find(|s| {
                s["Action"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == "s3:PutObject")
            })
            .unwrap();
        let expected: BTreeSet<_> = roots
            .iter()
            .flat_map(|root| {
                [
                    format!("{object_prefix}/{root}"),
                    format!("{object_prefix}/{root}/*"),
                ]
            })
            .collect();
        let actual: BTreeSet<_> = writes["Resource"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(actual, expected);
        let listing = statements
            .iter()
            .find(|s| s["Condition"].is_object())
            .unwrap();
        assert_eq!(
            listing["Condition"]["StringLike"]["s3:prefix"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
        // A lexical prefix is not a path ancestor: its sibling read survives.
        cfg.base_prefix = "t".into();
        let sibling = policy(
            &cfg,
            &[vec!["a".into(), "ab".into()], vec![], vec![], vec![]],
        )
        .unwrap();
        let sibling: serde_json::Value = serde_json::from_str(&sibling).unwrap();
        assert!(sibling["Statement"].as_array().unwrap().iter().any(|s| {
            s["Resource"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == &json!(format!("arn:aws:s3:::{}/t/ab/*", cfg.bucket)))
        }));
    }
    #[test]
    fn serialized_policy_exact_byte_boundary_and_full_prefix_limit() {
        let mut exact = None;
        for bucket_bytes in 1..=4 {
            let mut cfg = config();
            cfg.bucket = "b".repeat(bucket_bytes);
            for root_bytes in 1usize..=600 {
                let root = (0..root_bytes.div_ceil(100))
                    .map(|i| "r".repeat((root_bytes - i * 100).min(100)))
                    .collect::<Vec<_>>()
                    .join("/");
                let mut access: [Vec<String>; 4] = std::array::from_fn(|_| vec![]);
                access[0] = vec![root];
                if policy(&cfg, &access).is_ok_and(|p| p.len() == 2048) {
                    exact = Some((cfg, access));
                    break;
                }
            }
            if exact.is_some() {
                break;
            }
        }
        let (cfg, mut access) = exact.expect("valid policy at exactly 2048 bytes");
        assert_eq!(policy(&cfg, &access).unwrap().len(), 2048);
        access[0][0].push('r');
        assert_eq!(
            policy(&cfg, &access),
            Err(StorageIssueError::PolicyTooLarge)
        );
        access[0] = vec![vec!["r".repeat(128); 8].join("/")];
        assert_eq!(
            policy(&cfg, &access),
            Err(StorageIssueError::InvalidConfiguration)
        );
    }
    #[test]
    fn catalog_session_reads_only_under_the_base_prefix() {
        let cfg = config();
        let value: serde_json::Value =
            serde_json::from_str(&catalog_policy(&cfg).unwrap()).unwrap();
        assert_eq!(
            value["Statement"],
            json!([
                {"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::bucket"],
                 "Condition":{"StringLike":{"s3:prefix":["tenant/*"]}}},
                {"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/tenant/*"]},
            ])
        );
        assert_eq!(
            catalog_session_name("graphit-broker"),
            "graphit-broker-catalog"
        );
        assert_eq!(catalog_session_name(&"x".repeat(64)).len(), 64);
    }
    #[test]
    fn sdk_credential_data_requires_complete_fields_and_future_utc() {
        // SDK DATA validation only; this creates no Broker grant or network proof.
        let future = SystemTime::now() + Duration::from_secs(3600);
        let expiration = aws_sdk_sts::primitives::DateTime::from(future);
        let data = |fields: [&str; 3], exp| {
            aws_sdk_sts::types::Credentials::builder()
                .access_key_id(fields[0])
                .secret_access_key(fields[1])
                .session_token(fields[2])
                .expiration(exp)
                .build()
                .unwrap()
        };
        let (actual, text) =
            validated_credentials_expiry(&data(["key", "secret", "token"], expiration)).unwrap();
        assert_eq!(actual, future);
        assert!(text.ends_with('Z'));
        for fields in [
            ["", "secret", "token"],
            ["key", "", "token"],
            ["key", "secret", ""],
        ] {
            assert_eq!(
                validated_credentials_expiry(&data(fields, expiration)),
                Err(StorageIssueError::InvalidResponse)
            );
        }
        for seconds in [-1, 0, i64::MAX] {
            assert_eq!(
                validated_credentials_expiry(&data(
                    ["key", "secret", "token"],
                    aws_sdk_sts::primitives::DateTime::from_secs(seconds)
                )),
                Err(StorageIssueError::InvalidResponse)
            );
        }
    }
    #[tokio::test]
    async fn sdk_endpoint_environment_child() {
        if std::env::var("BROKER_STS_ENDPOINT_MODEL_CHILD").is_err() {
            return;
        }
        // SDK model/transport regression only: no Broker proof or STS response is fabricated.
        // The settings issuance and the catalog share, under this child's environment or profile.
        let route = AwsStorageRoute::new(config()).unwrap();
        let sts = route.sts_config(
            SharedCredentialsProvider::new(Credentials::new(
                "synthetic-model-key",
                "synthetic-model-secret",
                None,
                None,
                "fixture-model",
            )),
            Duration::from_secs(5),
        );
        let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let capture = observed.clone();
        let result = Client::new(&sts)
            .assume_role()
            .role_arn("arn:aws:iam::123456789012:role/fixture")
            .role_session_name("fixture-model")
            .customize()
            .map_request(move |request| {
                *capture.lock().unwrap() = Some(request.uri().to_string());
                Err::<_, std::io::Error>(std::io::Error::other(
                    "model request captured before network",
                ))
            })
            .send()
            .await;
        assert!(result.is_err());
        let url = observed
            .lock()
            .unwrap()
            .clone()
            .expect("actual SDK endpoint resolution observed");
        assert!(
            url.starts_with("https://sts."),
            "server-only AWS endpoint expected"
        );
    }
    #[tokio::test]
    async fn environment_and_profile_cannot_select_role_http_transport() {
        let folder = tempfile::tempdir().unwrap();
        let profile = folder.path().join("config");
        std::fs::write(
            &profile,
            "[default]\nendpoint_url = http://198.51.100.9:9999\n",
        )
        .unwrap();
        for source in ["environment", "profile"] {
            let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
            // Set only the SDK inputs this case exercises, independently of
            // the developer's profiles, endpoint mode, or AWS credentials.
            for (name, _) in std::env::vars_os() {
                if name
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("AWS_")
                {
                    command.env_remove(name);
                }
            }
            command
                .args([
                    "--exact",
                    "aws::tests::sdk_endpoint_environment_child",
                    "--test-threads=1",
                ])
                .env("BROKER_STS_ENDPOINT_MODEL_CHILD", source)
                .env("AWS_EC2_METADATA_DISABLED", "true")
                .env(
                    "AWS_CONFIG_FILE",
                    if source == "profile" {
                        profile.clone()
                    } else {
                        folder.path().join("absent-config")
                    },
                )
                .env(
                    "AWS_SHARED_CREDENTIALS_FILE",
                    folder.path().join("absent-credentials"),
                );
            if source == "environment" {
                command.env("AWS_ENDPOINT_URL_STS", "http://198.51.100.9:9999");
            }
            let mut child = command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let status = match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
                Ok(status) => status.unwrap(),
                Err(_) => {
                    child.kill().await.unwrap();
                    panic!("isolated {source} endpoint regression child timed out");
                }
            };
            assert!(
                status.success(),
                "isolated {source} endpoint regression child failed"
            );
        }
    }
}
