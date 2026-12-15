//! Project names, effective rights, removal impact and platform status for the console.
use super::{AdminState, ok, respond};
use crate::{RealtimeHub, http::within};
use axum::{
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use broker_control::{
    AccessPrincipal, EmbeddingCache, EmbeddingSpace, Error, LocalCaptchaProvider, LocalLogin,
    SystemAction,
};
use broker_models::{Backend, EmbeddingBackend, RerankBackend};
use broker_security::LocalAuthPurpose;
use broker_storage::{FaultKind, FaultStage, HubCatalogError, HubCatalogProject, HubCatalogReader};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

/// The most projects the console names; larger Hubs show ids past this.
const DIRECTORY_LIMIT: usize = 1000;
/// Artifact objects counted for the status page before it reports "at least".
const ARTIFACT_CAP: usize = 10_000;

/// Hub metadata reads for naming projects, with the configured routes.
pub struct AdminCatalog {
    pub reader: Arc<HubCatalogReader>,
    pub routes: Vec<String>,
}
/// What the status page reports beyond the database: build, models, realtime, sign-in.
#[derive(Default)]
pub struct AdminPlatform {
    pub version: String,
    pub started_at: Option<SystemTime>,
    pub catalog: Option<AdminCatalog>,
    pub embeddings: Option<Arc<EmbeddingBackend>>,
    /// The embedding cache and the space the configured model writes.
    pub embedding_cache: Option<(Arc<EmbeddingCache>, EmbeddingSpace)>,
    pub rerank: Option<Arc<RerankBackend>>,
    pub realtime: Option<Arc<RealtimeHub>>,
    pub local_login: Option<Arc<LocalLogin>>,
}
broker_security::redacted!(AdminPlatform);

/// Recent catalog reads; the console asks for names on most pages.
pub(super) struct Caches {
    directory: moka::sync::Cache<(), Arc<Vec<HubCatalogProject>>>,
    artifacts: moka::sync::Cache<(), usize>,
}
impl Default for Caches {
    fn default() -> Self {
        let ttl = Duration::from_secs(60);
        Self {
            directory: moka::sync::Cache::builder().time_to_live(ttl).build(),
            artifacts: moka::sync::Cache::builder().time_to_live(ttl).build(),
        }
    }
}

/// Why the catalog read failed, for the status page: the storage fault's category and stage,
/// or what else stopped the read.
#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct CatalogFailure {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage: Option<FaultStage>,
}
impl CatalogFailure {
    fn of(error: &HubCatalogError) -> Self {
        let (error, stage) = match error {
            HubCatalogError::Storage(fault) => (
                match fault.kind {
                    FaultKind::Forbidden => "forbidden",
                    FaultKind::Credentials => "credentials",
                    FaultKind::Timeout => "timeout",
                    FaultKind::Network => "network",
                    FaultKind::Configuration => "configuration",
                    FaultKind::Unavailable => "unavailable",
                },
                Some(fault.stage),
            ),
            HubCatalogError::Deadline => ("timeout", None),
            HubCatalogError::InvalidMetadata => ("invalid_metadata", None),
            _ => ("unavailable", None),
        };
        Self { error, stage }
    }
}

impl AdminState {
    /// Every named Hub project, `Ok(None)` without storage, or why the catalog failed.
    pub(super) async fn directory(
        &self,
    ) -> Result<Option<Arc<Vec<HubCatalogProject>>>, CatalogFailure> {
        let Some(catalog) = self.config.platform.catalog.as_ref() else {
            return Ok(None);
        };
        if let Some(cached) = self.caches.directory.get(&()) {
            return Ok(Some(cached));
        }
        // Boxed: the storage client's futures are large and the caller is already deep.
        let read = Box::pin(catalog.reader.directory(&catalog.routes, DIRECTORY_LIMIT));
        let projects = Arc::new(
            tokio::time::timeout(self.config.request_timeout, read)
                .await
                .unwrap_or(Err(HubCatalogError::Deadline))
                .map_err(|e| CatalogFailure::of(&e))?,
        );
        self.caches.directory.insert((), projects.clone());
        Ok(Some(projects))
    }
    pub(super) async fn names(&self) -> BTreeMap<String, String> {
        self.directory()
            .await
            .ok()
            .flatten()
            .map(|projects| {
                projects
                    .iter()
                    .map(|p| (p.id.clone(), p.name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Serialize)]
struct ProjectRef<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}
fn project_ref<'a>(id: &'a str, names: &'a BTreeMap<String, String>) -> ProjectRef<'a> {
    ProjectRef {
        id,
        name: names.get(id).map(String::as_str),
    }
}

/// Adds `name` and the caller's evaluated capabilities (`allowed`) to every project of a
/// `projects` document.
pub(super) async fn name_projects(
    state: &AdminState,
    session: &broker_control::AdminSession,
    body: Vec<u8>,
) -> Result<Option<Vec<u8>>, Error> {
    let names = state.names().await;
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return Ok(None);
    };
    let Some(projects) = value.get_mut("projects").and_then(|p| p.as_array_mut()) else {
        return Ok(None);
    };
    let ids: Vec<String> = projects
        .iter()
        .filter_map(|p| p.get("id")?.as_str().map(str::to_owned))
        .collect();
    if ids.len() != projects.len() {
        return Ok(None);
    }
    let allowed = state.control.session_capabilities(session, &ids).await?;
    for ((project, id), allowed) in projects.iter_mut().zip(&ids).zip(allowed) {
        if let Some(name) = names.get(id) {
            project["name"] = name.clone().into();
        }
        project["allowed"] = allowed.into();
    }
    Ok(serde_json::to_vec(&value).ok())
}
/// Adds the project directory to a grants document: every Hub project plus every project
/// id a rule names, with the names the Hub knows.
pub(super) fn grants_directory(body: Vec<u8>, names: &BTreeMap<String, String>) -> Option<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let mut ids: std::collections::BTreeSet<String> = names.keys().cloned().collect();
    for rule in value.get("rules")?.as_array()? {
        for project in rule
            .get("projects")
            .and_then(|p| p.as_array())
            .into_iter()
            .flatten()
        {
            match project.as_str() {
                Some("*") | None => {}
                Some(id) => {
                    ids.insert(id.to_owned());
                }
            }
        }
    }
    let projects: Vec<_> = ids.iter().map(|id| project_ref(id, names)).collect();
    value["projects"] = serde_json::to_value(projects).ok()?;
    serde_json::to_vec(&value).ok()
}

#[derive(Serialize)]
struct CapabilityWire<'a> {
    capability: &'a str,
    allowed: bool,
    grants: &'a [String],
}

/// `GET access?principal=…&project=…`: what a principal may do on a project.
pub(super) async fn access(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let query = request.uri().query().unwrap_or("").to_owned();
    respond(&state, &headers, async {
        state.allowed(&headers, SystemAction::GrantsRead).await?;
        let (mut principal, mut project) = (None, None);
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "principal" => principal = Some(value.into_owned()),
                "project" => project = Some(value.into_owned()),
                _ => {}
            }
        }
        let principal = AccessPrincipal::parse(principal.as_deref().unwrap_or(""))?;
        let project = project.as_deref().map(str::trim).filter(|p| !p.is_empty());
        let access = state.control.effective_access(principal, project).await?;
        let names = state.names().await;
        let capabilities: Vec<_> = access
            .capabilities
            .iter()
            .map(|c| CapabilityWire {
                capability: c.capability,
                allowed: c.allowed,
                grants: &c.grants,
            })
            .collect();
        let value = serde_json::json!({
            "principal": access.principal.to_string(),
            "project": access.project.as_deref().map(|id| project_ref(id, &names)),
            "known": access.known,
            "enabled": access.enabled,
            "capabilities": capabilities,
        });
        let bytes = state.encode(&value, || {
            Error::internal("access_read_failed", "Access unavailable")
        })?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}

/// `GET grants/{id}/impact`: who loses what when the grant is removed.
pub(super) async fn impact(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let Path(id) = id.map_err(|_| Error::invalid("invalid_grant", "Invalid resource grant"))?;
        state.allowed(&headers, SystemAction::GrantsRead).await?;
        let impact = state.control.grant_impact(&id).await?;
        let names = state.names().await;
        let affected: Vec<_> = impact
            .affected
            .iter()
            .map(|entry| {
                let lost: Vec<_> = entry
                    .lost
                    .iter()
                    .map(|(project, capabilities)| {
                        serde_json::json!({
                            "project": project.as_deref().map(|id| project_ref(id, &names)),
                            "capabilities": capabilities,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "principal": entry.principal.to_string(),
                    "label": entry.label,
                    "lost": lost,
                })
            })
            .collect();
        let value = serde_json::json!({
            "grant": impact.grant,
            "affected": affected,
            "unaffected": impact.unaffected,
        });
        let bytes = state.encode(&value, || {
            Error::internal("impact_read_failed", "Impact unavailable")
        })?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}

/// The embedding cache in the status: its limits, what it holds, and per space the
/// counters of every replica (`totals`, as last flushed) and of this one (`instance`).
async fn embedding_cache(
    state: &AdminState,
    cache: &EmbeddingCache,
    current: &EmbeddingSpace,
) -> serde_json::Value {
    let settings = cache.settings();
    let mut value = serde_json::json!({
        "enabled": settings.enabled, "max_entries": settings.max_entries,
        "max_bytes": settings.max_bytes, "ttl_seconds": settings.ttl.as_secs(),
        "flush_interval_ms": settings.flush_interval.as_millis() as u64,
        "current_space": hex::encode(current.hash),
    });
    match within(state.config.request_timeout, async {
        cache
            .status()
            .await
            .map_err(|_| Error::temporarily_unavailable())
    })
    .await
    {
        Ok(status) => {
            value["status"] = "ok".into();
            value["entries"] = status.entries.into();
            value["bytes"] = status.bytes.into();
            value["spaces"] = serde_json::to_value(status.spaces).unwrap_or_default();
        }
        Err(_) => value["status"] = "error".into(),
    }
    value
}

fn model_status(closed: Option<bool>) -> &'static str {
    match closed {
        None => "disabled",
        Some(true) => "stopped",
        Some(false) => "ok",
    }
}

/// `GET status`: health, version, uptime, counts and recent changes.
pub(super) async fn status(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        state.allowed(&headers, SystemAction::ConfigurationRead).await?;
        let platform = &state.config.platform;
        let started = Instant::now();
        let overview = state.control.admin_overview().await;
        let latency = started.elapsed().as_millis();
        let engine = match state.control.db().dialect() {
            broker_control::db::Dialect::Sqlite => "sqlite",
            broker_control::db::Dialect::Postgres => "postgres",
            broker_control::db::Dialect::Mysql => "mysql",
        };
        let directory = state.directory().await;
        let mut storage = match &directory {
            Ok(None) => serde_json::json!({"status": "disabled"}),
            Ok(Some(_)) => serde_json::json!({"status": "ok"}),
            Err(failure) => {
                let mut value = serde_json::to_value(failure).unwrap_or_default();
                value["status"] = "error".into();
                value
            }
        };
        let directory = directory.ok().flatten();
        let artifacts = match (&platform.catalog, &directory) {
            (Some(catalog), Some(projects)) => match state.caches.artifacts.get(&()) {
                Some(count) => Some(count),
                None => {
                    let ids: Vec<String> = projects.iter().map(|p| p.id.clone()).collect();
                    let mut total = Some(0usize);
                    for route in &catalog.routes {
                        let count = within(state.config.request_timeout, async {
                            Box::pin(catalog.reader.count_artifacts(route, &ids, ARTIFACT_CAP))
                                .await
                                .map_err(|_| Error::temporarily_unavailable())
                        })
                        .await;
                        total = total.zip(count.ok()).map(|(a, b)| a + b);
                    }
                    if let Some(count) = total {
                        state.caches.artifacts.insert((), count);
                    }
                    total
                }
            },
            _ => None,
        };
        // `backend` names the llama.cpp backend of a loaded local model: cpu, vulkan or metal.
        let model = |closed: Option<bool>, model: Option<&str>, protocol: Option<&str>, local: Option<bool>,
                     backend: Option<Backend>| {
            serde_json::json!({"status": model_status(closed), "model": model, "protocol": protocol, "local": local,
                "backend": backend.map(Backend::as_str)})
        };
        let embeddings = platform.embeddings.as_deref();
        let rerank = platform.rerank.as_deref();
        let cache = match &platform.embedding_cache {
            Some((cache, space)) => Some(embedding_cache(&state, cache, space).await),
            None => None,
        };
        let end = Instant::now() + state.config.request_timeout;
        let providers: Vec<String> = state
            .control
            .upstream()
            .and_then(|upstream| upstream.browser_options(end).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|option| option.name)
            .collect();
        let captcha = platform
            .local_login
            .as_ref()
            .and_then(|local| local.challenge(LocalAuthPurpose::AdminLogin))
            .map(|challenge| match challenge.provider() {
                LocalCaptchaProvider::Turnstile => "turnstile",
                LocalCaptchaProvider::Recaptcha => "recaptcha",
            });
        let uptime = platform
            .started_at
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .map(|d| d.as_secs());
        let started_at = platform.started_at.and_then(|at| {
            let micros = at.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_micros();
            chrono::DateTime::<chrono::Utc>::from_timestamp_micros(i64::try_from(micros).ok()?)
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        });
        let (database, counts, activity) = match &overview {
            Ok(o) => (
                serde_json::json!({"status":"ok","engine":engine,"latency_ms":latency}),
                serde_json::json!({
                    "projects": directory.as_ref().map(|d| d.len()),
                    "people": o.people, "services": o.services, "admins": o.admins,
                    "grants": o.grants, "artifacts": artifacts, "instances": o.instances,
                }),
                o.recent
                    .iter()
                    .map(|c| serde_json::json!({"kind":c.kind,"subject":c.subject,"label":c.label,"at":c.at}))
                    .collect::<Vec<_>>(),
            ),
            Err(_) => (
                serde_json::json!({"status":"error","engine":engine}),
                serde_json::json!({"projects": directory.as_ref().map(|d| d.len()), "artifacts": artifacts}),
                Vec::new(),
            ),
        };
        let mut embeddings_status = model(embeddings.map(EmbeddingBackend::closed), embeddings.map(EmbeddingBackend::model),
            embeddings.map(EmbeddingBackend::protocol), embeddings.map(|e| e.local_identity().is_some()),
            embeddings.and_then(EmbeddingBackend::local_backend));
        if let Some(cache) = cache {
            embeddings_status["cache"] = cache;
        }
        let mut routes = state.config.routes.names().map(str::to_owned).collect::<Vec<_>>();
        routes.sort();
        storage["routes"] = routes.into();
        storage["default_route"] = state.config.routes.default_route().into();
        let value = serde_json::json!({
            "version": platform.version,
            "started_at": started_at,
            "uptime_seconds": uptime,
            "database": database,
            "storage": storage,
            "models": {
                "embeddings": embeddings_status,
                "rerank": model(rerank.map(RerankBackend::closed), rerank.map(RerankBackend::model),
                    rerank.map(RerankBackend::protocol), rerank.map(|r| r.local_identity().is_some()),
                    rerank.and_then(RerankBackend::local_backend)),
            },
            "realtime": {"status": model_status(platform.realtime.as_ref().map(|hub| hub.is_closed()))},
            "sign_in": {"local": platform.local_login.is_some() && state.config.cookie.is_some(), "providers": providers, "captcha": captcha},
            "counts": counts,
            "activity": activity,
        });
        let bytes = state.encode(&value, || Error::internal("status_read_failed", "Status unavailable"))?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}
