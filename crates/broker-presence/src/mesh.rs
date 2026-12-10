//! The service mesh API: pushes of `graphit.mesh/v1` documents and reads of the resolved mesh.
//!
//! | Route | Needs |
//! |---|---|
//! | `PUT /v1/mesh/projects/{project_id}?version=` | an indexing worker (`indexing:work`); a registered repository pinned to the project, which is active in the Hub catalogue |
//! | `DELETE /v1/mesh/projects/{project_id}?version=` | an indexing worker (`indexing:work`) |
//! | `GET /v1/mesh?version=default\|all&kind=` | an authenticated caller; systems without `mesh:read` are anonymous |
//! | `GET /v1/mesh/projects/{project_id}?version=` | `mesh:read` on the project |
//! | `GET /v1/mesh/impact?project=&version=&kind=&identity=&depth=` | `mesh:read` on the project |
//!
//! Only indexing workers feed the mesh, with the long-lived credential they use for the job
//! API, so the mesh holds what the Broker indexes. Broker JWTs and local bearers of the API
//! audience are accepted; indexing job tokens are not.
use crate::http::{Authenticated, Ingress, finish, no_store, within};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Path, Request, State, rejection::PathRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{
    Accept, Action, Capability, Control, Error, Mesh, MeshCatalog, Module, canonical_project_id,
    mesh::{
        validate::{MAX_DOCUMENT_BYTES, parse_document, valid_version},
        view::{DEFAULT_DEPTH, MAX_DEPTH, Snapshot, VersionMode},
        wire::{Endpoint, Kind, MeshGraph, SystemDetail},
    },
};
use broker_storage::{HubCatalogError, HubCatalogReader};
use futures_util::future::BoxFuture;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// The mesh routes' settings.
pub struct MeshHttpConfig {
    /// Local bearers (service credentials, job tokens) of this audience are accepted.
    pub audience: String,
    /// Bounds each request, a push's recomputation included.
    pub request_timeout: Duration,
}
/// The mesh store, the catalogue that admits projects and the routes' settings.
pub struct MeshHttp {
    pub mesh: Arc<Mesh>,
    pub catalog: Arc<dyn MeshCatalog>,
    pub config: MeshHttpConfig,
}

/// Projects active in the Hub catalogue: `project.json` with status `active` on one of the
/// storage routes, the default route first.
pub struct HubMeshCatalog {
    reader: Arc<HubCatalogReader>,
    routes: Vec<String>,
}
impl HubMeshCatalog {
    pub fn new(reader: Arc<HubCatalogReader>, routes: Vec<String>) -> Self {
        Self { reader, routes }
    }
}
impl MeshCatalog for HubMeshCatalog {
    fn listed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, Error>> {
        Box::pin(async move {
            let mut listed = BTreeMap::new();
            for id in ids {
                for route in &self.routes {
                    match self.reader.active(route, id).await {
                        Ok(Some(name)) => {
                            listed.insert(id.clone(), name);
                            break;
                        }
                        // Metadata the catalogue itself would refuse lists nothing.
                        Ok(None) | Err(HubCatalogError::InvalidMetadata) => {}
                        Err(_) => {
                            return Err(Error::unavailable(
                                "catalog_unavailable",
                                "the Hub catalogue is unavailable",
                            ));
                        }
                    }
                }
            }
            Ok(listed)
        })
    }
}

struct MeshState {
    control: Arc<Control>,
    accept: Accept,
    mesh: Arc<Mesh>,
    catalog: Arc<dyn MeshCatalog>,
    timeout: Duration,
}
impl Ingress for MeshState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

pub fn mesh_router(control: Arc<Control>, http: MeshHttp) -> Result<Router, Error> {
    let audience = http.config.audience;
    if audience.trim().is_empty() || !crate::http::valid_timeout(http.config.request_timeout) {
        return Err(Error::configuration());
    }
    let state = Arc::new(MeshState {
        control,
        accept: Accept {
            native: true,
            local: Some(audience),
            upstream: false,
            scopes: Vec::new(),
            indexing_job: false,
        },
        mesh: http.mesh,
        catalog: http.catalog,
        timeout: http.config.request_timeout,
    });
    Ok(finish(
        Router::new()
            .route("/v1/mesh", get(graph))
            .route("/v1/mesh/impact", get(impact))
            .route(
                "/v1/mesh/projects/{project_id}",
                get(system).put(push).delete(remove),
            )
            .with_state(state),
    ))
}

fn invalid_query() -> Error {
    Error::invalid("invalid_query", "invalid mesh query")
}
fn invalid_project() -> Error {
    Error::invalid("invalid_project", "invalid project id")
}
pub(crate) fn system_not_found() -> Error {
    Error::not_found("mesh_system_not_found", "no such system in the mesh")
}
fn unavailable(error: Error) -> Error {
    error.context("mesh_unavailable")
}

/// The query's parameters, each at most once and each among `allowed`.
pub(crate) fn query(
    raw: Option<&str>,
    allowed: &[&str],
) -> Result<BTreeMap<String, String>, Error> {
    let raw = raw.unwrap_or("");
    if raw.len() > 8192 {
        return Err(invalid_query());
    }
    let mut params = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        if !allowed.contains(&key.as_ref())
            || params
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(invalid_query());
        }
    }
    Ok(params)
}
/// `version=default|all` (default `default`) and an optional `kind`.
pub(crate) fn graph_params(raw: Option<&str>) -> Result<(VersionMode, Option<Kind>), Error> {
    let params = query(raw, &["version", "kind"])?;
    let mode = match params.get("version").map(String::as_str) {
        None | Some("default") => VersionMode::Default,
        Some("all") => VersionMode::All,
        Some(_) => return Err(invalid_query().saying("version must be default or all")),
    };
    let kind = params.get("kind").map(|k| kind(k)).transpose()?;
    Ok((mode, kind))
}
fn kind(text: &str) -> Result<Kind, Error> {
    Kind::parse(text).ok_or_else(|| {
        Error::invalid(
            "invalid_kind",
            "kind must be http, grpc, graphql, topic, package or database",
        )
    })
}
/// An optional `version` parameter, checked.
pub(crate) fn version_param(raw: Option<&str>) -> Result<Option<String>, Error> {
    let mut params = query(raw, &["version"])?;
    let version = params.remove("version");
    if version.as_deref().is_some_and(|v| !valid_version(v)) {
        return Err(Error::invalid("invalid_version", "invalid version name"));
    }
    Ok(version)
}
pub(crate) fn project_path(path: Result<Path<String>, PathRejection>) -> Result<String, Error> {
    let Path(id) = path.map_err(|_| invalid_project())?;
    if canonical_project_id(&id) {
        Ok(id)
    } else {
        Err(invalid_project())
    }
}

/// One system version's detail, for a caller who may read it.
pub(crate) async fn detail(
    mesh: &Mesh,
    snapshot: &Snapshot,
    id: &str,
    version: Option<String>,
    visible: &(dyn Fn(&str) -> bool + Sync),
) -> Result<SystemDetail, Error> {
    let system = snapshot.system(id).ok_or_else(system_not_found)?;
    let version = version.unwrap_or_else(|| system.default_version.clone());
    // An unknown version is an unknown system, as in Graphit Code.
    if !system.versions.contains(&version) {
        return Err(system_not_found());
    }
    let document = mesh
        .document(id, &version)
        .await
        .map_err(unavailable)?
        .ok_or_else(system_not_found)?;
    Ok(snapshot.detail(visible, system, document))
}

async fn readable(
    state: &MeshState,
    principal: &broker_control::Principal,
    snapshot: &Snapshot,
) -> Result<BTreeSet<String>, Error> {
    state
        .control
        .granted_projects(
            principal,
            Module::Mesh,
            Action::Read,
            snapshot.systems.iter().map(|s| s.id.as_str()),
        )
        .await
}
async fn allow(
    state: &MeshState,
    principal: &broker_control::Principal,
    project: &str,
    action: Action,
) -> Result<(), Error> {
    state
        .control
        .authorize(
            principal,
            Some(project),
            Capability::Project(Module::Mesh, action),
        )
        .await
        .map(drop)
}
fn json(value: &impl Serialize) -> Response {
    no_store(Json(value).into_response())
}

async fn graph(
    State(state): State<Arc<MeshState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let (mode, kind) = graph_params(request.uri().query())?;
    within(state.timeout, async {
        let snapshot = state.mesh.snapshot().await.map_err(unavailable)?;
        let visible = readable(&state, &principal, &snapshot).await?;
        let graph: MeshGraph = snapshot.graph(&|id| visible.contains(id), mode, kind);
        Ok(json(&graph))
    })
    .await
}

async fn system(
    State(state): State<Arc<MeshState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let id = project_path(path)?;
    let version = version_param(request.uri().query())?;
    within(state.timeout, async {
        allow(&state, &principal, &id, Action::Read).await?;
        let snapshot = state.mesh.snapshot().await.map_err(unavailable)?;
        let visible = readable(&state, &principal, &snapshot).await?;
        let detail = detail(&state.mesh, &snapshot, &id, version, &|id| {
            visible.contains(id)
        })
        .await?;
        Ok(json(&detail))
    })
    .await
}

/// The caller is an indexing worker: it holds `indexing:work`, like on the job API.
async fn worker(state: &MeshState, principal: &broker_control::Principal) -> Result<(), Error> {
    state
        .control
        .authorize(principal, None, Capability::IndexingWork)
        .await
        .map(drop)
}
async fn push(
    State(state): State<Arc<MeshState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let id = project_path(path)?;
    let version = version_param(request.uri().query())?
        .ok_or_else(|| Error::invalid("invalid_version", "a version is required"))?;
    within(state.timeout, async {
        worker(&state, &principal).await?;
        // A worker publishes only the branches of registered repositories; so does the mesh.
        if !state.mesh.indexed(&id).await.map_err(unavailable)? {
            return Err(Error::denied());
        }
        let body = to_bytes(request.into_body(), MAX_DOCUMENT_BYTES)
            .await
            .map_err(|_| {
                Error::invalid("body_too_large", "the mesh document is larger than 8 MiB")
                    .with_status(StatusCode::PAYLOAD_TOO_LARGE)
            })?;
        let document = parse_document(&body, &id, &version)?;
        let listing = state
            .mesh
            .listing(&*state.catalog, Some(&id))
            .await
            .map_err(unavailable)?;
        if !listing.listed.contains_key(&id) {
            return Err(Error::conflict(
                "project_not_in_catalog",
                "the project is not active in the Hub catalogue",
            ));
        }
        state
            .mesh
            .put(&document, &listing)
            .await
            .map_err(unavailable)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

async fn remove(
    State(state): State<Arc<MeshState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let id = project_path(path)?;
    let version = version_param(request.uri().query())?
        .ok_or_else(|| Error::invalid("invalid_version", "a version is required"))?;
    within(state.timeout, async {
        worker(&state, &principal).await?;
        let listing = state
            .mesh
            .listing(&*state.catalog, None)
            .await
            .map_err(unavailable)?;
        // Removing a version that is already gone is not an error: a retried retire job
        // deletes it again.
        state
            .mesh
            .delete(&id, &version, &listing)
            .await
            .map_err(unavailable)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

async fn impact(
    State(state): State<Arc<MeshState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let mut params = query(
        request.uri().query(),
        &["project", "version", "kind", "identity", "depth"],
    )?;
    let project = params.remove("project").ok_or_else(invalid_query)?;
    let kind = kind(&params.remove("kind").ok_or_else(invalid_query)?)?;
    // An empty or missing identity means every interface of the kind.
    let identity = params.remove("identity").unwrap_or_default();
    if identity.len() > 4096 {
        return Err(Error::invalid(
            "invalid_identity",
            "the identity is too long",
        ));
    }
    let depth = match params.remove("depth") {
        Some(depth) => depth
            .parse::<usize>()
            .map_err(|_| Error::invalid("invalid_depth", "depth must be a number"))?
            .clamp(1, MAX_DEPTH),
        None => DEFAULT_DEPTH,
    };
    let version = params.remove("version");
    if version.as_deref().is_some_and(|v| !valid_version(v)) {
        return Err(Error::invalid("invalid_version", "invalid version name"));
    }
    within(state.timeout, async {
        let by_id = canonical_project_id(&project);
        if by_id {
            allow(&state, &principal, &project, Action::Read).await?;
        }
        let snapshot = state.mesh.snapshot().await.map_err(unavailable)?;
        let visible = readable(&state, &principal, &snapshot).await?;
        // By name, only readable systems are found, so a name reveals nothing.
        let system = snapshot
            .find(&project)
            .filter(|s| visible.contains(&s.id))
            .ok_or_else(system_not_found)?;
        let version = version.unwrap_or_else(|| system.default_version.clone());
        if !system.versions.contains(&version) {
            return Err(system_not_found());
        }
        let origin = Endpoint {
            system: system.id.clone(),
            version,
        };
        let impact = snapshot.impact(&|id| visible.contains(id), origin, kind, &identity, depth);
        Ok(json(&impact))
    })
    .await
}
