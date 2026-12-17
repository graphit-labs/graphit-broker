//! The console's view of the service mesh, now and in the past. Every route needs `projects.read`. An administrator
//! who may read every grant (`grants.read`) sees every system; anyone else sees the systems
//! their own grants give `mesh:read` on, and the rest as anonymous nodes.
use super::{AdminState, ok, respond};
use crate::mesh::{
    CompareParams, HistoryParams, SearchParams, View, When, comparison_of, graph_params,
    history_of, project_path, search_in, system_params,
};
use axum::{
    Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use broker_control::{
    AdminSession, Error, Mesh, MeshCatalog, SystemAction, SystemPermission, mesh::view::Snapshot,
};
use std::{collections::BTreeSet, sync::Arc};

/// The mesh the console reads and the catalogue its past is resolved with.
pub struct AdminMesh {
    pub mesh: Arc<Mesh>,
    pub catalog: Arc<dyn MeshCatalog>,
}

pub(super) fn routes(router: Router<Arc<AdminState>>) -> Router<Arc<AdminState>> {
    router
        .route("/admin/api/v1/mesh", get(graph))
        .route("/admin/api/v1/mesh/search", get(search))
        .route("/admin/api/v1/mesh/projects/{project_id}", get(system))
        .route(
            "/admin/api/v1/mesh/projects/{project_id}/history",
            get(history),
        )
        .route(
            "/admin/api/v1/mesh/projects/{project_id}/compare",
            get(compare),
        )
}

impl AdminState {
    fn mesh(&self) -> Result<&AdminMesh, Error> {
        self.config
            .mesh
            .as_ref()
            .ok_or_else(|| Error::not_found("capability_disabled", "the mesh is disabled"))
    }
    /// The projects among `ids` this session reads in full; `None` is every one.
    async fn mesh_visible(
        &self,
        session: &AdminSession,
        ids: Vec<String>,
    ) -> Result<Option<BTreeSet<String>>, Error> {
        if session.allows(SystemPermission::Action(SystemAction::GrantsRead)) {
            return Ok(None);
        }
        let capabilities = self.control.session_capabilities(session, &ids).await?;
        Ok(Some(
            ids.into_iter()
                .zip(capabilities)
                .filter(|(_, caps)| caps.contains(&"mesh:read"))
                .map(|(id, _)| id)
                .collect(),
        ))
    }
    /// Refuses a project the session may not read.
    async fn mesh_allowed(&self, session: &AdminSession, id: &str) -> Result<(), Error> {
        let visible = self.mesh_visible(session, vec![id.to_owned()]).await?;
        if sees(&visible, id) {
            Ok(())
        } else {
            Err(Error::denied())
        }
    }
    fn mesh_json(&self, value: &impl serde::Serialize) -> Result<Response, Error> {
        let bytes = self.encode(value, || {
            Error::internal("mesh_read_failed", "Could not read the mesh")
        })?;
        Ok(ok(StatusCode::OK, bytes))
    }
}
fn sees(visible: &Option<BTreeSet<String>>, id: &str) -> bool {
    visible.as_ref().is_none_or(|ids| ids.contains(id))
}

fn projects(snapshot: &Snapshot) -> Vec<String> {
    snapshot.projects().into_iter().map(str::to_owned).collect()
}

async fn graph(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let params = graph_params(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let (mode, kind, when) = params?;
        let at = match when {
            When::At(at) => Some(at),
            _ => None,
        };
        let AdminMesh { mesh, catalog } = state.mesh()?;
        let View { snapshot, .. } = View::load(mesh, &**catalog, at).await?;
        let visible = state.mesh_visible(&session, projects(&snapshot)).await?;
        state.mesh_json(&snapshot.graph(&|id| sees(&visible, id), mode, kind))
    })
    .await
}

async fn system(
    State(state): State<Arc<AdminState>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let params = system_params(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let id = project_path(path)?;
        let (version, when) = params?;
        let AdminMesh { mesh, catalog } = state.mesh()?;
        state.mesh_allowed(&session, &id).await?;
        let (view, version) = View::of(mesh, &**catalog, when, &id, version).await?;
        let visible = state
            .mesh_visible(&session, projects(&view.snapshot))
            .await?;
        let detail = view
            .detail(mesh, &id, version, &|id| sees(&visible, id))
            .await?;
        state.mesh_json(&detail)
    })
    .await
}

async fn history(
    State(state): State<Arc<AdminState>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let params = HistoryParams::parse(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let id = project_path(path)?;
        let params = params?;
        let mesh = &state.mesh()?.mesh;
        state.mesh_allowed(&session, &id).await?;
        state.mesh_json(&history_of(mesh, &id, params).await?)
    })
    .await
}

async fn compare(
    State(state): State<Arc<AdminState>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let params = CompareParams::parse(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let id = project_path(path)?;
        let params = params?;
        let mesh = &state.mesh()?.mesh;
        state.mesh_allowed(&session, &id).await?;
        state.mesh_json(&comparison_of(mesh, &id, params).await?)
    })
    .await
}

async fn search(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let params = SearchParams::parse(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let params = params?;
        let mesh = &state.mesh()?.mesh;
        let recorded = mesh.recorded().await?;
        let readable = state
            .mesh_visible(&session, recorded.clone())
            .await?
            .unwrap_or_else(|| recorded.into_iter().collect());
        state.mesh_json(&search_in(mesh, &readable, params).await?)
    })
    .await
}
