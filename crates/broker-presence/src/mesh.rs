//! The service mesh API: pushes of `graphit.mesh/v2` documents and reads of the resolved mesh.
//!
//! | Route | Needs |
//! |---|---|
//! | `PUT /v1/mesh/projects/{project_id}?version=` | an indexing worker (`indexing:work`) that holds the branch's index job in the repository pinned to the project |
//! | `GET /v1/mesh?version=default\|all&kind=&at=` | an authenticated caller; systems without `mesh:read` are anonymous |
//! | `GET /v1/mesh/projects/{project_id}?version=&at=\|revision=` | `mesh:read` on the project |
//! | `GET /v1/mesh/projects/{project_id}/history?version=&before=&limit=` | `mesh:read` on the project |
//! | `GET /v1/mesh/projects/{project_id}/compare?version=&from=\|at=&to=` | `mesh:read` on the project |
//! | `GET /v1/mesh/search?q=&project=&version=&kind=&limit=` | an authenticated caller; only systems with `mesh:read` are searched |
//! | `GET /v1/mesh/impact?project=&version=&kind=&identity=&depth=&at=\|revision=` | `mesh:read` on the project |
//!
//! Without `at` or `revision` the latest mesh answers; with one, the mesh as it was then.
//!
//! Only indexing workers feed the mesh, with the long-lived credential they use for the job
//! API, and only for the branch they are indexing, so the mesh holds what the Broker indexes.
//! Nobody deletes a document: the Broker drops it once its branch is no longer indexed
//! ([`Mesh::reconcile`]). Broker JWTs and local bearers of the API audience are accepted;
//! indexing job tokens are not.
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
        From as CompareFrom, Past,
        history::{
            Comparison, History, MAX_SEARCH_LIMIT, SEARCH_LIMIT, SearchResult, parse_moment,
            search as search_history,
        },
        validate::{MAX_DOCUMENT_BYTES, parse_document, valid_version},
        view::{DEFAULT_DEPTH, MAX_DEPTH, Snapshot, VersionMode},
        wire::{Endpoint, Kind, MeshGraph, Scope, SystemDetail},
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
            .route("/v1/mesh/search", get(search))
            .route("/v1/mesh/projects/{project_id}", get(system).put(push))
            .route("/v1/mesh/projects/{project_id}/history", get(history))
            .route("/v1/mesh/projects/{project_id}/compare", get(compare))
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
/// Which state of the mesh a read answers for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum When {
    Latest,
    /// Microseconds.
    At(i64),
    /// One system's revision: the mesh as of when it was recorded.
    Revision(u64),
}
fn moment(text: &str) -> Result<i64, Error> {
    parse_moment(text).ok_or_else(|| {
        Error::invalid(
            "invalid_time",
            "at must be an RFC 3339 time or a date (2026-12-17)",
        )
    })
}
fn number(text: &str) -> Result<u64, Error> {
    text.parse()
        .map_err(|_| invalid_query().saying("revisions and limits are numbers"))
}
/// Takes `at` or `revision` out of `params`.
fn when(params: &mut BTreeMap<String, String>) -> Result<When, Error> {
    match (params.remove("at"), params.remove("revision")) {
        (None, None) => Ok(When::Latest),
        (Some(at), None) => Ok(When::At(moment(&at)?)),
        (None, Some(revision)) => Ok(When::Revision(number(&revision)?)),
        (Some(_), Some(_)) => Err(invalid_query().saying("pass at or revision, not both")),
    }
}
/// `version=default|all` (default `default`), an optional `kind` and an optional `at`.
pub(crate) fn graph_params(raw: Option<&str>) -> Result<(VersionMode, Option<Kind>, When), Error> {
    let mut params = query(raw, &["version", "kind", "at"])?;
    let mode = match params.get("version").map(String::as_str) {
        None | Some("default") => VersionMode::Default,
        Some("all") => VersionMode::All,
        Some(_) => return Err(invalid_query().saying("version must be default or all")),
    };
    let kind = params.get("kind").map(|k| kind(k)).transpose()?;
    Ok((mode, kind, when(&mut params)?))
}
fn kind(text: &str) -> Result<Kind, Error> {
    Kind::parse(text).ok_or_else(|| {
        Error::invalid(
            "invalid_kind",
            "kind must be http, grpc, graphql, topic, package, database or resource",
        )
    })
}
/// Takes an optional `version` out of `params`, checked.
fn version(params: &mut BTreeMap<String, String>) -> Result<Option<String>, Error> {
    let version = params.remove("version");
    if version.as_deref().is_some_and(|v| !valid_version(v)) {
        return Err(Error::invalid("invalid_version", "invalid version name"));
    }
    Ok(version)
}
pub(crate) fn system_params(raw: Option<&str>) -> Result<(Option<String>, When), Error> {
    let mut params = query(raw, &["version", "at", "revision"])?;
    Ok((version(&mut params)?, when(&mut params)?))
}
/// `version`, `before` and `limit` of a history read.
pub(crate) struct HistoryParams {
    version: Option<String>,
    before: Option<u64>,
    limit: Option<usize>,
}
impl HistoryParams {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, Error> {
        let mut params = query(raw, &["version", "before", "limit"])?;
        Ok(Self {
            version: version(&mut params)?,
            before: params.get("before").map(|n| number(n)).transpose()?,
            limit: limit(&params)?,
        })
    }
}
fn limit(params: &BTreeMap<String, String>) -> Result<Option<usize>, Error> {
    let limit = params.get("limit").map(|n| number(n)).transpose()?;
    Ok(limit.map(|n| usize::try_from(n).unwrap_or(usize::MAX)))
}
/// `version`, `from` or `at`, and `to` of a comparison.
pub(crate) struct CompareParams {
    version: Option<String>,
    from: CompareFrom,
    to: Option<u64>,
}
impl CompareParams {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, Error> {
        let mut params = query(raw, &["version", "from", "at", "to"])?;
        Ok(Self {
            version: version(&mut params)?,
            to: params.get("to").map(|n| number(n)).transpose()?,
            from: match (params.get("from"), params.get("at")) {
                (None, None) => CompareFrom::Previous,
                (Some(from), None) => CompareFrom::Revision(number(from)?),
                (None, Some(at)) => CompareFrom::At(moment(at)?),
                (Some(_), Some(_)) => {
                    return Err(invalid_query().saying("pass from or at, not both"));
                }
            },
        })
    }
}
/// `q`, `project` (id or name), `version`, `kind` and `limit` of a history search.
pub(crate) struct SearchParams {
    query: String,
    project: Option<String>,
    version: Option<String>,
    kind: Option<Kind>,
    limit: usize,
}
impl SearchParams {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, Error> {
        let mut params = query(raw, &["q", "project", "version", "kind", "limit"])?;
        let query = params.remove("q").unwrap_or_default();
        if query.len() > 4096 {
            return Err(invalid_query().saying("the query is too long"));
        }
        Ok(Self {
            query,
            project: params.remove("project"),
            version: version(&mut params)?,
            kind: params.get("kind").map(|k| kind(k)).transpose()?,
            limit: limit(&params)?
                .unwrap_or(SEARCH_LIMIT)
                .clamp(1, MAX_SEARCH_LIMIT),
        })
    }
}
pub(crate) fn project_path(path: Result<Path<String>, PathRejection>) -> Result<String, Error> {
    let Path(id) = path.map_err(|_| invalid_project())?;
    if canonical_project_id(&id) {
        Ok(id)
    } else {
        Err(invalid_project())
    }
}

/// The mesh at one moment: the stored resolution, or a past one with its documents.
pub(crate) struct View {
    pub snapshot: Snapshot,
    past: Option<Past>,
}
impl View {
    pub(crate) async fn load(
        mesh: &Mesh,
        catalog: &dyn MeshCatalog,
        at: Option<i64>,
    ) -> Result<Self, Error> {
        let Some(at) = at else {
            return Ok(Self {
                snapshot: mesh.snapshot().await.map_err(unavailable)?,
                past: None,
            });
        };
        let mut past = mesh.past(catalog, at).await.map_err(unavailable)?;
        Ok(Self {
            snapshot: std::mem::take(&mut past.snapshot),
            past: Some(past),
        })
    }
    /// The mesh `when` names for `project`, and the version a revision pins.
    pub(crate) async fn of(
        mesh: &Mesh,
        catalog: &dyn MeshCatalog,
        when: When,
        project: &str,
        version: Option<String>,
    ) -> Result<(Self, Option<String>), Error> {
        let (at, version) = match when {
            When::Latest => (None, version),
            When::At(at) => (Some(at), version),
            When::Revision(revision) => {
                let (version, at) = mesh
                    .revision_time(project, version.as_deref(), revision)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| {
                        Error::not_found(
                            "mesh_revision_not_found",
                            "no such revision of this system",
                        )
                    })?;
                (Some(at), Some(version))
            }
        };
        Ok((Self::load(mesh, catalog, at).await?, version))
    }

    /// One system version's detail, for a caller who may read it.
    pub(crate) async fn detail(
        &self,
        mesh: &Mesh,
        id: &str,
        version: Option<String>,
        visible: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<SystemDetail, Error> {
        let system = self.snapshot.system(id).ok_or_else(system_not_found)?;
        let version = version.unwrap_or_else(|| system.default_version.clone());
        // An unknown version is an unknown system, as in Graphit Code.
        if !system.versions.contains(&version) {
            return Err(system_not_found());
        }
        let (revision, document) = match &self.past {
            Some(past) => {
                let (at, document) = past
                    .documents
                    .get(&(id.to_owned(), version))
                    .ok_or_else(system_not_found)?;
                (Some(at.clone()), document.clone())
            }
            None => (
                mesh.latest_revision(id, &version)
                    .await
                    .map_err(unavailable)?,
                mesh.document(id, &version)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(system_not_found)?,
            ),
        };
        Ok(self.snapshot.detail(visible, system, document, revision))
    }
}

/// A page of the project's history, for a caller who may read it.
pub(crate) async fn history_of(
    mesh: &Mesh,
    id: &str,
    params: HistoryParams,
) -> Result<History, Error> {
    mesh.history(id, params.version.as_deref(), params.before, params.limit)
        .await
        .map_err(unavailable)?
        .ok_or_else(system_not_found)
}
/// What changed between two revisions, for a caller who may read the project.
pub(crate) async fn comparison_of(
    mesh: &Mesh,
    id: &str,
    params: CompareParams,
) -> Result<Comparison, Error> {
    mesh.compare(id, params.version.as_deref(), params.from, params.to)
        .await
        .map_err(|error| match error.code {
            "mesh_revision_not_found" => error,
            _ => unavailable(error),
        })?
        .ok_or_else(system_not_found)
}
/// Searches the history of the `readable` projects.
pub(crate) async fn search_in(
    mesh: &Mesh,
    readable: &BTreeSet<String>,
    params: SearchParams,
) -> Result<SearchResult, Error> {
    let mut timelines = mesh.timelines(readable).await.map_err(unavailable)?;
    timelines.retain(|t| {
        params
            .project
            .as_ref()
            .is_none_or(|p| t.system.id == *p || t.system.name.eq_ignore_ascii_case(p))
            && params.version.as_ref().is_none_or(|v| t.version == *v)
    });
    Ok(search_history(
        Scope::Broker,
        &timelines,
        &params.query,
        params.kind,
        params.limit,
    ))
}

async fn readable(
    state: &MeshState,
    principal: &broker_control::Principal,
    snapshot: &Snapshot,
) -> Result<BTreeSet<String>, Error> {
    state
        .control
        .granted_projects(principal, Module::Mesh, Action::Read, snapshot.projects())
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
    let (mode, kind, when) = graph_params(request.uri().query())?;
    within(state.timeout, async {
        let at = match when {
            When::At(at) => Some(at),
            _ => None,
        };
        let view = View::load(&state.mesh, &*state.catalog, at).await?;
        let visible = readable(&state, &principal, &view.snapshot).await?;
        let graph: MeshGraph = view.snapshot.graph(&|id| visible.contains(id), mode, kind);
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
    let (version, when) = system_params(request.uri().query())?;
    within(state.timeout, async {
        allow(&state, &principal, &id, Action::Read).await?;
        let (view, version) = View::of(&state.mesh, &*state.catalog, when, &id, version).await?;
        let visible = readable(&state, &principal, &view.snapshot).await?;
        let detail = view
            .detail(&state.mesh, &id, version, &|id| visible.contains(id))
            .await?;
        Ok(json(&detail))
    })
    .await
}

async fn history(
    State(state): State<Arc<MeshState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let id = project_path(path)?;
    let params = HistoryParams::parse(request.uri().query())?;
    within(state.timeout, async {
        allow(&state, &principal, &id, Action::Read).await?;
        Ok(json(&history_of(&state.mesh, &id, params).await?))
    })
    .await
}

async fn compare(
    State(state): State<Arc<MeshState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let id = project_path(path)?;
    let params = CompareParams::parse(request.uri().query())?;
    within(state.timeout, async {
        allow(&state, &principal, &id, Action::Read).await?;
        Ok(json(&comparison_of(&state.mesh, &id, params).await?))
    })
    .await
}

async fn search(
    State(state): State<Arc<MeshState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let params = SearchParams::parse(request.uri().query())?;
    within(state.timeout, async {
        let recorded = state.mesh.recorded().await.map_err(unavailable)?;
        let readable = state
            .control
            .granted_projects(
                &principal,
                Module::Mesh,
                Action::Read,
                recorded.iter().map(String::as_str),
            )
            .await?;
        Ok(json(&search_in(&state.mesh, &readable, params).await?))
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
    let version = version(&mut query(request.uri().query(), &["version"])?)?
        .ok_or_else(|| Error::invalid("invalid_version", "a version is required"))?;
    within(state.timeout, async {
        worker(&state, &principal).await?;
        // A worker pushes only the branch it is indexing, as it publishes only that branch.
        if !state
            .mesh
            .leased(&id, &version, &principal.canonical_subject())
            .await
            .map_err(unavailable)?
        {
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
            .listing(&*state.catalog, Some(&document))
            .await
            .map_err(unavailable)?;
        // A branch can be indexed before the default one, which lists the project in the Hub: its
        // document is kept and takes part once the project is listed.
        state
            .mesh
            .put(&document, &listing)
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
        &[
            "project", "version", "kind", "identity", "depth", "at", "revision",
        ],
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
    let version = version(&mut params)?;
    let when = when(&mut params)?;
    within(state.timeout, async {
        let by_id = canonical_project_id(&project);
        if by_id {
            allow(&state, &principal, &project, Action::Read).await?;
        }
        // A revision belongs to one system, so it is named by id.
        if matches!(when, When::Revision(_)) && !by_id {
            return Err(invalid_query().saying("a revision needs the project's id"));
        }
        let (view, version) =
            View::of(&state.mesh, &*state.catalog, when, &project, version).await?;
        let snapshot = &view.snapshot;
        let visible = readable(&state, &principal, snapshot).await?;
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
