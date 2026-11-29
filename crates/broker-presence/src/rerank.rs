//! `POST /v1/rerank`: authenticated reranking with a per-caller response cache.
mod request;

use crate::http::ModelError as WireError;
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Control, Error as ModelAdmissionError, ModelAdmission, ModelKind};
use broker_models::{RerankBackend, RerankResult};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct RerankHttpConfig {
    pub model: String,
    pub model_revision: String,
    pub recipe: String,
    pub max_documents: NonZeroUsize,
    pub max_document_bytes: NonZeroUsize,
    pub request_body_bytes: NonZeroUsize,
    pub response_body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub local_audience: String,
    pub required_scopes: Vec<String>,
    pub cache_ttl: Duration,
    pub cache_entries: usize,
}

struct RerankState {
    control: Arc<Control>,
    config: RerankHttpConfig,
    backend: Arc<RerankBackend>,
    /// Ranked results per request key, bounded by TTL and entry count.
    cache: moka::sync::Cache<[u8; 32], Arc<Vec<RerankResult>>>,
}
pub fn rerank_router(
    control: Arc<Control>,
    config: RerankHttpConfig,
    backend: Arc<RerankBackend>,
) -> Result<Router, broker_control::Error> {
    router(control, config, backend)
}
fn router(
    control: Arc<Control>,
    config: RerankHttpConfig,
    backend: Arc<RerankBackend>,
) -> Result<Router, broker_control::Error> {
    if [&config.model, &config.model_revision, &config.recipe]
        .iter()
        .any(|value| {
            value.is_empty()
                || value.trim() != value.as_str()
                || value.chars().any(char::is_control)
        })
        || !crate::http::valid_timeout(config.request_timeout)
        || Instant::now().checked_add(config.cache_ttl).is_none()
        || config.local_audience.trim().is_empty()
        || config.required_scopes.iter().any(|s| s.trim().is_empty())
    {
        return Err(broker_control::Error::configuration());
    }
    for bytes in [
        config.request_body_bytes,
        config.response_body_bytes,
        config.max_document_bytes,
    ] {
        if bytes.get() > isize::MAX as usize {
            return Err(broker_control::Error::configuration());
        }
    }
    let cache = moka::sync::Cache::builder()
        .max_capacity(config.cache_entries as u64)
        // Moka rejects TTLs over 1,000 years; a year is already effectively unbounded.
        .time_to_live(config.cache_ttl.min(Duration::from_secs(365 * 24 * 3600)))
        .build();
    let state = RerankState {
        control,
        config,
        backend,
        cache,
    };
    Ok(Router::new()
        .route("/v1/rerank", post(handle))
        .with_state(Arc::new(state)))
}
pub fn disabled_rerank_router() -> Router {
    Router::new().route(
        "/v1/rerank",
        post(|| async { WireError::Disabled.into_response() }),
    )
}

fn check(proof: &mut ModelAdmission) -> Result<(), WireError> {
    proof.check().map_err(WireError::admission)
}
fn check_owner(backend: &RerankBackend, proof: &mut ModelAdmission) -> Result<(), WireError> {
    check(proof)?;
    if backend.closed() {
        return Err(WireError::Upstream);
    }
    Ok(())
}
async fn handle(State(state): State<Arc<RerankState>>, request: Request) -> Response {
    let original = Instant::now() + state.config.request_timeout;
    serve(&state, request, original)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}
async fn serve(
    state: &RerankState,
    request: Request,
    original: Instant,
) -> Result<Response, WireError> {
    let authorization =
        crate::http::optional_bearer(request.headers()).map_err(|()| WireError::Authentication)?;
    let raw = authorization.as_ref().map(|v| v.token());
    let mut proof = authorize(state, raw, original)
        .await
        .map_err(WireError::admission)?;
    check_owner(&state.backend, &mut proof)?;
    let read = tokio::time::timeout_at(
        proof.deadline().into(),
        axum::body::to_bytes(request.into_body(), state.config.request_body_bytes.get()),
    )
    .await;
    check_owner(&state.backend, &mut proof)?;
    let bytes = read
        .map_err(|_| WireError::Upstream)?
        .map_err(|_| WireError::BodyTooLarge)?;
    let input = request::decode(&bytes, &state.config, &mut proof)?;
    let key = cache_key(state, &input, &mut proof)?;
    let hit = state.cache.get(&key);
    check_owner(&state.backend, &mut proof)?;
    let (results, was_hit) = match hit {
        Some(results) => (results, true),
        None => {
            let result = state
                .backend
                .rerank(input.query, input.documents, input.top_n, proof.deadline())
                .await;
            let results = match result {
                Ok(results) => results,
                Err(error) => {
                    if error.temporal() {
                        proof.check().map_err(WireError::admission)?;
                    }
                    return Err(WireError::Upstream);
                }
            };
            check_owner(&state.backend, &mut proof)?;
            (Arc::new(results), false)
        }
    };
    // Refresh SQL after computation/HIT; retain the first genuine authentication cutoff.
    check_owner(&state.backend, &mut proof)?;
    let captured_cutoff = proof.deadline();
    let mut fresh = match authorize(state, raw, captured_cutoff).await {
        Ok(fresh) => fresh,
        Err(error) => {
            if admission_temporal(&error) {
                proof.check().map_err(WireError::admission)?;
            }
            return Err(WireError::admission(error));
        }
    };
    check_current(state, &mut proof, &mut fresh)?;
    if fresh.cache_scope() != proof.cache_scope() {
        return Err(WireError::Authentication);
    }
    let bytes = encode(state, &results, &mut proof, &mut fresh)?;
    if !was_hit && !state.config.cache_ttl.is_zero() && state.config.cache_entries > 0 {
        state.cache.insert(key, results);
    }
    check_current(state, &mut proof, &mut fresh)?;
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        "x-graphit-cache",
        HeaderValue::from_static(if was_hit { "HIT" } else { "MISS" }),
    );
    Ok(response)
}
fn cache_key(
    state: &RerankState,
    input: &request::Decoded,
    proof: &mut ModelAdmission,
) -> Result<[u8; 32], WireError> {
    let mut hash = Sha256::new();
    hash.update(b"graphit-rerank-response-v1");
    hash.update(proof.cache_scope());
    for part in [
        state.backend.protocol(),
        state.backend.effective_identity(),
        state.backend.model(),
        &state.config.model,
        &state.config.model_revision,
        &state.config.recipe,
        &input.query,
    ] {
        check_owner(&state.backend, proof)?;
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part.as_bytes());
    }
    hash.update((input.top_n as u64).to_le_bytes());
    hash.update((input.documents.len() as u64).to_le_bytes());
    for doc in &input.documents {
        check_owner(&state.backend, proof)?;
        hash.update((doc.len() as u64).to_le_bytes());
        hash.update(doc.as_bytes());
    }
    check_owner(&state.backend, proof)?;
    Ok(hash.finalize().into())
}
#[derive(Serialize)]
struct Success<'a> {
    results: &'a [RerankResult],
    model: &'a str,
}
struct Output<'a> {
    bytes: Vec<u8>,
    maximum: usize,
    proof: &'a mut ModelAdmission,
    fresh: &'a mut ModelAdmission,
    backend: &'a RerankBackend,
    error: Option<WireError>,
}
impl Write for Output<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = check_owner(self.backend, self.proof)
            .and_then(|()| self.fresh.check().map_err(WireError::admission))
            .and_then(|()| {
                if self
                    .bytes
                    .len()
                    .checked_add(buf.len())
                    .is_none_or(|n| n > self.maximum)
                {
                    return Err(WireError::Upstream);
                }
                self.bytes
                    .try_reserve(buf.len())
                    .map_err(|_| WireError::Upstream)?;
                self.bytes.extend_from_slice(buf);
                Ok(())
            });
        if let Err(error) = result {
            self.error = Some(error);
            return Err(io::Error::other("rerank response rejected"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn encode(
    state: &RerankState,
    results: &[RerankResult],
    proof: &mut ModelAdmission,
    fresh: &mut ModelAdmission,
) -> Result<Vec<u8>, WireError> {
    let mut output = Output {
        bytes: Vec::new(),
        maximum: state.config.response_body_bytes.get(),
        proof,
        fresh,
        backend: &state.backend,
        error: None,
    };
    let response = Success {
        results,
        model: &state.config.model,
    };
    serde_json::to_writer(&mut output, &response)
        .map_err(|_| output.error.unwrap_or(WireError::Upstream))?;
    check_owner(output.backend, output.proof)?;
    output.fresh.check().map_err(WireError::admission)?;
    Ok(output.bytes)
}

async fn authorize(
    state: &RerankState,
    raw: Option<&str>,
    original: Instant,
) -> Result<ModelAdmission, ModelAdmissionError> {
    state
        .control
        .admit_model(
            ModelKind::Rerank,
            raw,
            &state.config.local_audience,
            &state.config.required_scopes,
            original,
        )
        .await
}

fn admission_temporal(error: &ModelAdmissionError) -> bool {
    error.code == "deadline"
}
fn check_current(
    state: &RerankState,
    proof: &mut ModelAdmission,
    fresh: &mut ModelAdmission,
) -> Result<(), WireError> {
    check_owner(&state.backend, proof)?;
    fresh.check().map_err(WireError::admission)
}
