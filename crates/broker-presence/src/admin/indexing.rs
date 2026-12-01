//! Administration of repository indexing: repositories, their project and webhook secret,
//! branches, jobs and workers. Reads need `repositories.read`, changes `repositories.write`.
use super::{AdminState, body, ok, path, respond};
use axum::{
    Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::Uri,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post, put},
};
use broker_control::{
    Error, Indexing, SystemAction,
    indexing::{ProjectConfirmation, RepositoryInput},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(super) fn routes(router: Router<Arc<AdminState>>) -> Router<Arc<AdminState>> {
    router
        .route(
            "/admin/api/v1/repositories",
            get(repositories).post(register),
        )
        .route(
            "/admin/api/v1/repositories/{id}",
            get(repository).delete(delete_repository),
        )
        .route("/admin/api/v1/repositories/{id}/probe", post(probe))
        .route("/admin/api/v1/repositories/{id}/project", put(confirm))
        .route(
            "/admin/api/v1/repositories/{id}/webhook-secret",
            post(rotate_secret),
        )
        .route("/admin/api/v1/repositories/{id}/branches", get(branches))
        .route("/admin/api/v1/repositories/{id}/scan", post(scan))
        .route(
            "/admin/api/v1/repositories/{id}/branches/{hash}/reindex",
            post(reindex),
        )
        .route("/admin/api/v1/indexing/jobs", get(jobs))
        .route("/admin/api/v1/indexing/jobs/{id}", get(job))
        .route("/admin/api/v1/indexing/jobs/{id}/cancel", post(cancel))
        .route("/admin/api/v1/indexing/jobs/{id}/retry", post(retry))
        .route("/admin/api/v1/indexing/workers", get(workers))
}

fn invalid() -> Error {
    Error::invalid("invalid_repository", "Invalid repository request")
}
fn disabled() -> Error {
    Error::not_found("capability_disabled", "indexing is disabled")
}
impl AdminState {
    fn indexing(&self) -> Result<&Arc<Indexing>, Error> {
        self.config.indexing.as_ref().ok_or_else(disabled)
    }
}
fn json(state: &AdminState, status: StatusCode, value: &impl Serialize) -> Result<Response, Error> {
    let bytes = state.encode(value, || {
        Error::internal("indexing_read_failed", "Could not read indexing state")
    })?;
    Ok(ok(status, bytes))
}

async fn repositories(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let repositories = state.indexing()?.repositories().await?;
        json(
            &state,
            StatusCode::OK,
            &serde_json::json!({ "repositories": repositories }),
        )
    })
    .await
}
async fn register(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let input: RepositoryInput = body(request, invalid).await?;
        let registered = state.indexing()?.register(&input, &session.subject).await?;
        json(&state, StatusCode::CREATED, &registered)
    })
    .await
}
async fn repository(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let indexing = state.indexing()?;
        let repository = indexing.repository(&id).await?;
        let branches = indexing.branches(&id).await?;
        let jobs = indexing.jobs(Some(&id), 50).await?;
        json(
            &state,
            StatusCode::OK,
            &serde_json::json!({ "repository": repository, "branches": branches, "jobs": jobs }),
        )
    })
    .await
}
async fn delete_repository(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        state.indexing()?.delete_repository(&id).await?;
        Ok(ok(StatusCode::NO_CONTENT, Vec::new()))
    })
    .await
}
async fn probe(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let job = state.indexing()?.probe(&id, &session.subject).await?;
        json(
            &state,
            StatusCode::ACCEPTED,
            &serde_json::json!({ "job": job }),
        )
    })
    .await
}
async fn confirm(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let input: ProjectConfirmation = body(request, invalid).await?;
        let repository = state
            .indexing()?
            .confirm_project(&id, &input, &session.subject)
            .await?;
        json(
            &state,
            StatusCode::OK,
            &serde_json::json!({ "repository": repository }),
        )
    })
    .await
}
async fn rotate_secret(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let secret = state.indexing()?.rotate_secret(&id).await?;
        json(&state, StatusCode::OK, &secret)
    })
    .await
}
async fn branches(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let branches = state.indexing()?.branches(&id).await?;
        json(
            &state,
            StatusCode::OK,
            &serde_json::json!({ "branches": branches }),
        )
    })
    .await
}
async fn scan(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let job = state.indexing()?.scan(&id, &session.subject).await?;
        json(
            &state,
            StatusCode::ACCEPTED,
            &serde_json::json!({ "job": job }),
        )
    })
    .await
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReindexInput {
    #[serde(default)]
    force: bool,
}
async fn reindex(
    State(state): State<Arc<AdminState>>,
    ids: Result<Path<(String, String)>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let (id, hash) = path(ids, invalid)?;
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let input: ReindexInput = body(request, invalid).await.unwrap_or_default();
        let job = state
            .indexing()?
            .reindex(&id, &hash, input.force, &session.subject)
            .await?;
        json(
            &state,
            StatusCode::ACCEPTED,
            &serde_json::json!({ "job": job }),
        )
    })
    .await
}
/// `?repository=<id>&limit=<n>`.
async fn jobs(State(state): State<Arc<AdminState>>, uri: Uri, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        let mut repository = None;
        let mut limit = 100;
        for (key, value) in form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()) {
            match key.as_ref() {
                "repository" => repository = Some(value.into_owned()),
                "limit" => limit = value.parse().map_err(|_| invalid())?,
                _ => return Err(invalid()),
            }
        }
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let jobs = state.indexing()?.jobs(repository.as_deref(), limit).await?;
        json(&state, StatusCode::OK, &serde_json::json!({ "jobs": jobs }))
    })
    .await
}
async fn job(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let job = state.indexing()?.job(&id).await?;
        json(&state, StatusCode::OK, &serde_json::json!({ "job": job }))
    })
    .await
}
async fn cancel(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let job = state.indexing()?.cancel_job(&id).await?;
        json(&state, StatusCode::OK, &serde_json::json!({ "job": job }))
    })
    .await
}
async fn retry(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let id = path(id, invalid)?;
        let session = state
            .writer(&headers, SystemAction::RepositoriesWrite)
            .await?;
        let job = state.indexing()?.retry_job(&id, &session.subject).await?;
        json(
            &state,
            StatusCode::ACCEPTED,
            &serde_json::json!({ "job": job }),
        )
    })
    .await
}
async fn workers(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        state
            .allowed(&headers, SystemAction::RepositoriesRead)
            .await?;
        let workers = state.indexing()?.workers().await?;
        json(
            &state,
            StatusCode::OK,
            &serde_json::json!({ "workers": workers }),
        )
    })
    .await
}
