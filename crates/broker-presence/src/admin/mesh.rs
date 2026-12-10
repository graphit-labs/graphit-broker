//! The console's view of the service mesh. Both routes need `projects.read`. An administrator
//! who may read every grant (`grants.read`) sees every system; anyone else sees the systems
//! their own grants give `mesh:read` on, and the rest as anonymous nodes.
use super::{AdminState, ok, respond};
use crate::mesh::{detail, graph_params, project_path, version_param};
use axum::{
    Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use broker_control::{
    AdminSession, Error, Mesh, SystemAction, SystemPermission, mesh::view::Snapshot,
};
use std::{collections::BTreeSet, sync::Arc};

pub(super) fn routes(router: Router<Arc<AdminState>>) -> Router<Arc<AdminState>> {
    router
        .route("/admin/api/v1/mesh", get(graph))
        .route("/admin/api/v1/mesh/projects/{project_id}", get(system))
}

impl AdminState {
    fn mesh(&self) -> Result<&Arc<Mesh>, Error> {
        self.config
            .mesh
            .as_ref()
            .ok_or_else(|| Error::not_found("capability_disabled", "the mesh is disabled"))
    }
    /// The systems this session reads in full; `None` is every system.
    async fn mesh_visible(
        &self,
        session: &AdminSession,
        snapshot: &Snapshot,
    ) -> Result<Option<BTreeSet<String>>, Error> {
        if session.allows(SystemPermission::Action(SystemAction::GrantsRead)) {
            return Ok(None);
        }
        let ids: Vec<String> = snapshot.projects().into_iter().map(str::to_owned).collect();
        let capabilities = self.control.session_capabilities(session, &ids).await?;
        Ok(Some(
            ids.into_iter()
                .zip(capabilities)
                .filter(|(_, caps)| caps.contains(&"mesh:read"))
                .map(|(id, _)| id)
                .collect(),
        ))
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

async fn graph(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let params = graph_params(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let (mode, kind) = params?;
        let snapshot = state.mesh()?.snapshot().await?;
        let visible = state.mesh_visible(&session, &snapshot).await?;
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
    let version = version_param(request.uri().query());
    respond(&state, &headers, async {
        let session = state.allowed(&headers, SystemAction::ProjectsRead).await?;
        let id = project_path(path)?;
        let version = version?;
        let mesh = state.mesh()?;
        let snapshot = mesh.snapshot().await?;
        let visible = state.mesh_visible(&session, &snapshot).await?;
        if !sees(&visible, &id) {
            return Err(Error::denied());
        }
        let detail = detail(mesh, &snapshot, &id, version, &|id| sees(&visible, id)).await?;
        state.mesh_json(&detail)
    })
    .await
}
