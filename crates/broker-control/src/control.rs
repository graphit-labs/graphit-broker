//! Authentication and authorization for every route: one [`Control`] per server.
//!
//! [`Control::authenticate`] turns a bearer into a [`Principal`] (a Broker-issued JWT or a
//! local opaque bearer, read fresh from the database). [`Control::authorize`] checks one
//! [`Capability`] against the current grants. Grants are checked on every call: the revision
//! is read each time and the compiled [`Policy`] is reused only while it is unchanged.
use crate::{
    BrokerAccessVerifier, FlowLimits, ModelKind, Oidc, StorageScope, UpstreamBearerVerifier,
    config::DbConfig,
    db::Db,
    error::Error,
    identity::{safe_identity_segment, valid_identity_subject},
    local_bearer::{self, LocalUser},
    resource_grants,
    resource_policy::{Policy, Who},
    storage_policy,
    upstream_oidc::bearer_failure,
};
use broker_security::CredentialDigester;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

/// Which credentials a route accepts and the scopes each must carry.
#[derive(Clone, Debug, Default)]
pub struct Accept {
    /// Broker-issued access JWTs.
    pub native: bool,
    /// Local opaque bearers (`gb_at_`, `gb_sc_`) issued for this audience.
    pub local: Option<String>,
    /// JWTs from the configured upstream OIDC providers.
    pub upstream: bool,
    pub scopes: Vec<String>,
    /// Indexing job tokens (`gb_ij_`), for the routes a worker's job uses.
    pub indexing_job: bool,
}

/// The attributes of a verified Broker access JWT.
pub struct NativeClaims {
    pub issuer: String,
    pub subject: String,
    pub client_id: String,
    pub jti: String,
    /// Every `aud` value, in token order.
    pub audience: Vec<String>,
    pub username: Option<String>,
    /// The person's display name, when the token carries one.
    pub name: Option<String>,
    pub organization: Option<String>,
    pub teams: Vec<String>,
    pub scopes: Vec<String>,
    pub expires_at: SystemTime,
}
broker_security::redacted!(NativeClaims);

/// The attributes of a verified upstream OIDC access token.
pub struct UpstreamUser {
    pub issuer: String,
    pub subject: String,
    pub name: String,
    pub email: String,
    pub username: String,
    pub organization: String,
    pub teams: Vec<String>,
    /// Roles read from the provider's configured role claim, if it has one.
    pub roles: Option<Vec<String>>,
    pub expires_at: SystemTime,
}
broker_security::redacted!(UpstreamUser);

/// An authenticated caller.
pub enum Principal {
    Native(NativeClaims),
    Local(LocalUser),
    Upstream(UpstreamUser),
}
broker_security::redacted!(Principal);
impl Principal {
    pub fn issuer(&self) -> &str {
        match self {
            Self::Native(c) => &c.issuer,
            Self::Local(_) => local_bearer::LOCAL_ISSUER,
            Self::Upstream(u) => &u.issuer,
        }
    }
    pub fn subject(&self) -> &str {
        match self {
            Self::Native(c) => &c.subject,
            Self::Local(u) => &u.subject,
            Self::Upstream(u) => &u.subject,
        }
    }
    /// The person's display name, falling back to the username.
    pub fn display_name(&self) -> Option<&str> {
        let (name, username) = match self {
            Self::Native(c) => (c.name.as_deref(), c.username.as_deref()),
            Self::Local(u) => (Some(u.name.as_str()), Some(u.username.as_str())),
            Self::Upstream(u) => (Some(u.name.as_str()), Some(u.username.as_str())),
        };
        [name, username]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|s| !s.is_empty())
    }
    /// The username, organization and teams grants select on.
    pub fn username(&self) -> Option<&str> {
        self.who().username
    }
    pub fn organization(&self) -> Option<&str> {
        self.who().organization.filter(|o| !o.is_empty())
    }
    pub fn teams(&self) -> &[String] {
        self.who().teams
    }
    /// A local service identity (a service credential's or an indexing job's caller).
    pub fn is_service(&self) -> bool {
        matches!(self, Self::Local(u) if u.kind() == crate::LocalIdentityKind::Service)
    }
    /// `issuer|subject`, the caller's identity across issuers.
    pub fn canonical_subject(&self) -> String {
        format!("{}|{}", self.issuer(), self.subject())
    }
    pub fn expires_at(&self) -> SystemTime {
        match self {
            Self::Native(c) => c.expires_at,
            Self::Local(u) => u.expires_at,
            Self::Upstream(u) => u.expires_at,
        }
    }
    /// The token's `exp` as a monotonic instant, converted once from the wall clock now.
    pub fn authentication_expiry(&self) -> tokio::time::Instant {
        let left = self
            .expires_at()
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO);
        tokio::time::Instant::now() + left
    }
    pub(crate) fn who(&self) -> Who<'_> {
        match self {
            Self::Native(c) => Who {
                issuer: &c.issuer,
                subject: &c.subject,
                username: c.username.as_deref(),
                organization: c.organization.as_deref(),
                teams: &c.teams,
            },
            Self::Local(u) => Who {
                issuer: local_bearer::LOCAL_ISSUER,
                subject: &u.subject,
                username: Some(&u.username),
                organization: Some(&u.organization),
                teams: &u.teams,
            },
            Self::Upstream(u) => Who {
                issuer: &u.issuer,
                subject: &u.subject,
                username: Some(&u.username),
                organization: Some(&u.organization),
                teams: &u.teams,
            },
        }
    }
}

/// The logical modules of a project.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Module {
    Task,
    Memory,
    Knowledge,
    Ast,
    Answer,
    /// The service mesh: reading a project's system. It is read-only: indexing workers feed it.
    Mesh,
    Hub,
}
impl Module {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Task => "task",
            Self::Memory => "memory",
            Self::Knowledge => "knowledge",
            Self::Ast => "ast",
            Self::Answer => "answer",
            Self::Mesh => "mesh",
            Self::Hub => "hub",
        }
    }
    /// The grant capability for `action`; the Hub and Mesh modules are read-only.
    pub const fn capability(self, action: Action) -> Option<&'static str> {
        Some(match (self, action) {
            (Self::Task, Action::Read) => "task:read",
            (Self::Task, Action::Write) => "task:write",
            (Self::Memory, Action::Read) => "memory:read",
            (Self::Memory, Action::Write) => "memory:write",
            (Self::Knowledge, Action::Read) => "knowledge:read",
            (Self::Knowledge, Action::Write) => "knowledge:write",
            (Self::Ast, Action::Read) => "ast:read",
            (Self::Ast, Action::Write) => "ast:write",
            (Self::Answer, Action::Read) => "answer:read",
            (Self::Answer, Action::Write) => "answer:write",
            (Self::Mesh, Action::Read) => "mesh:read",
            (Self::Mesh, Action::Write) => return None,
            (Self::Hub, Action::Read) => "hub",
            (Self::Hub, Action::Write) => return None,
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Read,
    Write,
}
impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresenceOp {
    Read,
    Publish,
}
impl PresenceOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "presence:read",
            Self::Publish => "presence:publish",
        }
    }
}

/// One thing a caller may be allowed to do.
#[derive(Clone, Debug)]
pub enum Capability {
    /// A logical project module; needs a project.
    Project(Module, Action),
    /// Presence on a project, or on every project when none is given.
    Presence(PresenceOp),
    /// Storage credentials for this scope.
    Storage(StorageScope),
    /// Hub discovery, for a project or for any.
    Hub,
    Inference(ModelKind),
    /// Leasing and running repository indexing jobs (`indexing:work`, on every project).
    IndexingWork,
    /// Keeping the AI provider keys of the people signed in to a Graphit Code server
    /// (`ai_keys`), each with that person's own token.
    AiKeys,
}

/// The database, the trusted JWT keys and the compiled policy of one server. A clone is a
/// cheap handle over the same database and policy cache.
#[derive(Clone)]
pub struct Control {
    db: Db,
    digester: Arc<CredentialDigester>,
    native: Option<Arc<BrokerAccessVerifier>>,
    upstream: Option<Arc<UpstreamBearerVerifier>>,
    oidc: Option<Arc<Oidc>>,
    flows: FlowLimits,
    timeout: Duration,
    shutdown: Duration,
    policy: Arc<Mutex<Option<Arc<Policy>>>>,
    /// A system identity (the indexing bot) administrators may not change or delete.
    protected: Option<Arc<str>>,
}
broker_security::redacted!(Control);

impl Control {
    /// Opens and migrates the configured database within its startup budget. Add the
    /// trusted keys and providers with the `with_*` methods, then share it in an `Arc`.
    pub async fn open(config: DbConfig, digester: CredentialDigester) -> Result<Self, Error> {
        let db = Db::open(&config).await?;
        Ok(Self {
            shutdown: config.shutdown,
            flows: config.flows,
            ..Self::new(db, Arc::new(digester), None, config.operation)
        })
    }
    /// Stops new work and closes the database within its shutdown budget, waiting for
    /// current transactions.
    pub async fn close(&self) -> Result<(), Error> {
        self.db.close(Instant::now() + self.shutdown).await
    }
    /// A control over an already open database; `timeout` bounds each transaction.
    pub fn new(
        db: Db,
        digester: Arc<CredentialDigester>,
        native: Option<Arc<BrokerAccessVerifier>>,
        timeout: Duration,
    ) -> Self {
        Self {
            db,
            digester,
            native,
            upstream: None,
            oidc: None,
            flows: FlowLimits::default(),
            timeout,
            shutdown: timeout,
            policy: Arc::default(),
            protected: None,
        }
    }
    /// Protects the local identity `username` from administrative changes.
    pub fn with_protected_identity(mut self, username: &str) -> Self {
        self.protected = Some(Arc::from(username));
        self
    }
    pub(crate) fn protected_identity(&self) -> Option<&str> {
        self.protected.as_deref()
    }
    /// Trusts Broker-issued access JWTs signed by `native`.
    pub fn with_native(mut self, native: Arc<BrokerAccessVerifier>) -> Self {
        self.native = Some(native);
        self
    }
    /// Trusts the configured upstream OIDC providers for routes that accept them.
    pub fn with_upstream(mut self, upstream: Option<Arc<UpstreamBearerVerifier>>) -> Self {
        self.upstream = upstream;
        self
    }
    /// The same control with each transaction bounded by `timeout`; the policy cache is shared.
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            timeout,
            ..self.clone()
        }
    }
    /// Serves the OpenID Provider. Its issuer and the trusted Broker JWT keys must name the
    /// same API audience as its authorization policy.
    pub fn with_oidc(mut self, oidc: Oidc) -> Result<Self, Error> {
        let audience = &oidc.authorization.api_audience;
        if oidc.issuer.api_audience() != audience
            || self
                .native
                .as_ref()
                .is_some_and(|native| native.api_audience() != audience)
        {
            return Err(Error::internal(
                "configuration",
                "the OIDC issuer, verifier and policy name different API audiences",
            ));
        }
        self.oidc = Some(Arc::new(oidc));
        Ok(self)
    }
    pub(crate) fn oidc_settings(&self) -> Option<&Oidc> {
        self.oidc.as_deref()
    }
    pub(crate) fn native(&self) -> Option<&BrokerAccessVerifier> {
        self.native.as_deref()
    }
    /// Bounds the stored browser login flows.
    pub fn with_flows(mut self, flows: FlowLimits) -> Self {
        self.flows = flows;
        self
    }
    pub fn db(&self) -> &Db {
        &self.db
    }
    pub fn upstream(&self) -> Option<&Arc<UpstreamBearerVerifier>> {
        self.upstream.as_ref()
    }
    pub(crate) fn digester(&self) -> &CredentialDigester {
        &self.digester
    }
    pub(crate) fn flows(&self) -> FlowLimits {
        self.flows
    }
    pub(crate) fn deadline(&self) -> Instant {
        Instant::now() + self.timeout
    }

    /// Verifies `bearer` as a local opaque bearer (by its prefix) or a Broker JWT.
    pub async fn authenticate(&self, bearer: &str, accept: &Accept) -> Result<Principal, Error> {
        if let Some(kind) = local_bearer::kind(bearer) {
            if kind == local_bearer::LocalBearerKind::IndexingJob && !accept.indexing_job {
                return Err(Error::unauthorized());
            }
            let audience = accept.local.as_deref().ok_or_else(Error::unauthorized)?;
            let user = local_bearer::verify(
                &self.db,
                &self.digester,
                kind,
                bearer,
                audience,
                &accept.scopes,
                self.deadline(),
            )
            .await
            .map_err(|e| e.context("authentication_unavailable"))?;
            return Ok(Principal::Local(user));
        }
        if accept.upstream
            && let Some(upstream) = &self.upstream
            && !upstream
                .selects_native(bearer, self.deadline())
                .map_err(bearer_failure)?
        {
            let verified = upstream
                .verify(bearer, self.deadline())
                .await
                .map_err(bearer_failure)?;
            return upstream_user(verified).map(Principal::Upstream);
        }
        let verifier = self
            .native
            .as_deref()
            .filter(|_| accept.native)
            .ok_or_else(Error::unauthorized)?;
        verifier
            .verify(bearer, &accept.scopes)
            .map(Principal::Native)
            .map_err(Error::from)
    }

    /// The current compiled policy. The grants revision is read on every call.
    pub async fn policy(&self) -> Result<Arc<Policy>, Error> {
        self.current_policy()
            .await
            .map_err(|e| e.context("authorization_unavailable"))
    }
    async fn current_policy(&self) -> Result<Arc<Policy>, Error> {
        let mut tx = self.db.read(self.deadline()).await?;
        let revision = resource_grants::revision(&mut tx).await?;
        let cached = self.cached().filter(|p| p.revision() == revision);
        if let Some(policy) = cached {
            tx.commit().await?;
            return Ok(policy);
        }
        let snapshot = resource_grants::read(&mut tx).await?;
        tx.commit().await?;
        let policy = Arc::new(Policy::compile(&snapshot));
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = Some(policy.clone());
        Ok(policy)
    }
    /// Every stored grant rule, read fresh.
    pub async fn grants(&self) -> Result<crate::ResourceGrantSnapshot, Error> {
        let result = async {
            let mut tx = self.db.read(self.deadline()).await?;
            let snapshot = resource_grants::read(&mut tx).await?;
            tx.commit().await?;
            Ok(snapshot)
        };
        result
            .await
            .map_err(|e: Error| e.context("authorization_unavailable"))
    }
    fn cached(&self) -> Option<Arc<Policy>> {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Checks `capability` against the current grants. A denial is Forbidden.
    pub async fn authorize(
        &self,
        principal: &Principal,
        project: Option<&str>,
        capability: Capability,
    ) -> Result<Arc<Policy>, Error> {
        if let Some(project) = project
            && !crate::instance_registry::canonical_project_id(project)
        {
            return Err(Error::invalid("invalid_project", "invalid project id"));
        }
        let policy = self.policy().await?;
        if allows(&policy, Some(principal), project, &capability)? {
            Ok(policy)
        } else {
            Err(Error::denied())
        }
    }
}

impl Control {
    /// The projects among `projects` on which the caller holds `module`'s `action`, checked
    /// against one read of the current grants.
    pub async fn granted_projects<'a>(
        &self,
        principal: &Principal,
        module: Module,
        action: Action,
        projects: impl IntoIterator<Item = &'a str>,
    ) -> Result<std::collections::BTreeSet<String>, Error> {
        let policy = self.policy().await?;
        let capability = Capability::Project(module, action);
        let mut granted = std::collections::BTreeSet::new();
        for project in projects {
            if allows(&policy, Some(principal), Some(project), &capability)? {
                granted.insert(project.to_owned());
            }
        }
        Ok(granted)
    }
}

/// The profile of a verified upstream token; oversized identities are refused.
fn upstream_user(verified: crate::upstream_oidc::UpstreamBearer) -> Result<UpstreamUser, Error> {
    let profile = verified.profile;
    if !valid_identity_subject(&profile.subject, 512)
        || verified.username.len() > 512
        || verified
            .claim_roles
            .as_ref()
            .is_some_and(|roles| roles.iter().any(|r| !safe_identity_segment(r, 128)))
    {
        return Err(Error::unauthorized());
    }
    Ok(UpstreamUser {
        issuer: verified.issuer,
        subject: profile.subject,
        name: profile.name,
        email: profile.email,
        username: verified.username,
        organization: verified.organization,
        teams: verified.teams,
        roles: verified.claim_roles,
        expires_at: verified.expires_at,
    })
}

/// Whether `policy` grants `capability`; `None` is an anonymous caller.
pub(crate) fn allows(
    policy: &Policy,
    principal: Option<&Principal>,
    project: Option<&str>,
    capability: &Capability,
) -> Result<bool, Error> {
    allows_who(policy, principal.map(Principal::who), project, capability)
}
/// Whether `policy` grants `capability` to these caller attributes; `None` is anonymous.
pub(crate) fn allows_who(
    policy: &Policy,
    who: Option<Who<'_>>,
    project: Option<&str>,
    capability: &Capability,
) -> Result<bool, Error> {
    Ok(match capability {
        Capability::Project(module, action) => {
            let capability = module
                .capability(*action)
                .ok_or_else(|| Error::invalid("invalid_operation", "invalid project operation"))?;
            let project = project
                .ok_or_else(|| Error::invalid("invalid_project", "a project is required"))?;
            match who {
                Some(who) => policy.allows(who, capability, Some(project))?,
                None => false,
            }
        }
        Capability::Presence(op) => match who {
            Some(who) => policy.allows(who, op.as_str(), project)?,
            None => false,
        },
        Capability::Storage(scope) => match who {
            Some(who) => storage_policy::evaluate(policy, who, scope, "")?.is_some(),
            None => false,
        },
        Capability::Hub => policy.hub_matches(who)?.any(|(_, rule)| {
            rule.projects.is_empty()
                || rule
                    .projects
                    .iter()
                    .any(|p| p == "*" || project.is_none_or(|project| p == project))
        }),
        Capability::Inference(kind) => policy.allows_inference(who, kind.capability())?,
        Capability::IndexingWork => match who {
            Some(who) => policy.allows(who, "indexing:work", None)?,
            None => false,
        },
        Capability::AiKeys => match who {
            Some(who) => policy.allows(who, "ai_keys", None)?,
            None => false,
        },
    })
}
