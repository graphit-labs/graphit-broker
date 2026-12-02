//! Repository indexing over HTTP: the worker job API and the repository webhooks.
//!
//! Workers authenticate with a credential granted `indexing:work`. Webhooks carry no bearer;
//! each is verified with its repository's secret before anything is parsed.
use crate::http::{Authenticated, Ingress, finish, json_body, within};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{post, put},
};
use broker_control::{
    Accept, Control, Error, Indexing,
    indexing::{
        CompleteOutcome, LeaseOutcome, WebhookDelivery, WebhookOutcome,
        wire::{CompleteRequest, HeartbeatRequest, LeaseRequest, WorkerRegistration},
    },
};
use std::{net::IpAddr, num::NonZeroUsize, sync::Arc, time::Duration};

/// The connection's peer address, added per connection by the server.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub IpAddr);

/// The longest lease poll; the request timeout is added on top of it.
const MAX_WAIT: Duration = Duration::from_millis(25_000);

pub struct IndexingHttpConfig {
    /// Worker credentials (`gb_sc_`) are local bearers of this audience.
    pub audience: String,
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
    pub webhook_body_bytes: NonZeroUsize,
}

struct IndexingState {
    indexing: Arc<Indexing>,
    accept: Accept,
    config: IndexingHttpConfig,
}
impl Ingress for IndexingState {
    fn control(&self) -> &Control {
        self.indexing.control()
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

pub fn indexing_router(
    indexing: Arc<Indexing>,
    config: IndexingHttpConfig,
) -> Result<Router, Error> {
    if !crate::http::valid_timeout(config.request_timeout) || config.audience.trim().is_empty() {
        return Err(Error::configuration());
    }
    let webhook_limit = DefaultBodyLimit::max(config.webhook_body_bytes.get());
    let limit = DefaultBodyLimit::max(config.body_bytes.get());
    let state = Arc::new(IndexingState {
        indexing,
        accept: Accept {
            native: true,
            local: Some(config.audience.clone()),
            upstream: false,
            scopes: Vec::new(),
            indexing_job: false,
        },
        config,
    });
    let workers = Router::new()
        .route("/v1/indexing/workers/{worker_id}", put(register))
        .route("/v1/indexing/jobs/lease", post(lease))
        .route("/v1/indexing/jobs/{id}/heartbeat", post(heartbeat))
        .route("/v1/indexing/jobs/{id}/complete", post(complete))
        .layer(limit)
        .with_state(state.clone());
    let webhooks = Router::new()
        .route("/v1/indexing/webhooks/{repository}", post(webhook))
        .layer(webhook_limit)
        .with_state(state);
    Ok(finish(workers.merge(webhooks)).layer(crate::http::no_store_layer()))
}

async fn register(
    State(state): State<Arc<IndexingState>>,
    Authenticated(principal): Authenticated,
    Path(worker): Path<String>,
    request: Request,
) -> Result<Response, Error> {
    within(state.config.request_timeout, async {
        let input: WorkerRegistration = json_body(request).await?;
        state
            .indexing
            .register_worker(&principal, &worker, &input)
            .await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

async fn lease(
    State(state): State<Arc<IndexingState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    within(state.config.request_timeout + MAX_WAIT, async {
        let input: LeaseRequest = json_body(request).await?;
        Ok(match state.indexing.lease(&principal, &input).await? {
            LeaseOutcome::Job(job) => Json(job).into_response(),
            LeaseOutcome::Empty => StatusCode::NO_CONTENT.into_response(),
        })
    })
    .await
}

async fn heartbeat(
    State(state): State<Arc<IndexingState>>,
    Authenticated(principal): Authenticated,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Error> {
    within(state.config.request_timeout, async {
        let input: HeartbeatRequest = json_body(request).await?;
        let response = state.indexing.heartbeat(&principal, &id, &input).await?;
        Ok(Json(response).into_response())
    })
    .await
}

async fn complete(
    State(state): State<Arc<IndexingState>>,
    Authenticated(principal): Authenticated,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Error> {
    within(state.config.request_timeout, async {
        let input: CompleteRequest = json_body(request).await?;
        let outcome = match state.indexing.complete(&principal, &id, &input).await? {
            CompleteOutcome::Succeeded => "succeeded",
            CompleteOutcome::Superseded => "superseded",
            CompleteOutcome::Failed => "failed",
            CompleteOutcome::Retrying => "retrying",
        };
        Ok(Json(serde_json::json!({ "state": outcome })).into_response())
    })
    .await
}

async fn webhook(
    State(state): State<Arc<IndexingState>>,
    Path(repository): Path<String>,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<Response, Error> {
    let body = body.map_err(|_| {
        Error::invalid("body_too_large", "the request body is too large")
            .with_status(StatusCode::PAYLOAD_TOO_LARGE)
    })?;
    within(state.config.request_timeout, async {
        let header = |name: &str| {
            let mut values = headers.get_all(name).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value.to_str().ok().map(str::to_owned),
                _ => None,
            }
        };
        let outcome = state
            .indexing
            .webhook(WebhookDelivery {
                repository: &repository,
                peer: peer.map(|Extension(PeerAddr(address))| address),
                header: &header,
                body: &body,
            })
            .await?;
        let (status, word) = match outcome {
            WebhookOutcome::Queued => (StatusCode::ACCEPTED, "queued"),
            WebhookOutcome::Duplicate => (StatusCode::OK, "duplicate"),
            WebhookOutcome::Ignored => (StatusCode::OK, "ignored"),
        };
        Ok((status, Json(serde_json::json!({ "status": word }))).into_response())
    })
    .await
}
