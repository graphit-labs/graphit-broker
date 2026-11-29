//! `POST /v1/embeddings`: authenticated, cached embeddings from the configured provider.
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
use broker_control::{
    Control, EmbeddingCacheEntry, EmbeddingCacheKey, EmbeddingCacheLimits,
    EmbeddingCacheProvenance, Error, ModelAdmission, ModelKind,
};
use broker_models::{EmbeddingBackend, InputType};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, Write},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct EmbeddingsHttpConfig {
    pub model: String,
    pub model_revision: String,
    pub recipe: String,
    pub dimensions: NonZeroUsize,
    pub max_batch: NonZeroUsize,
    pub max_input_bytes: NonZeroUsize,
    pub request_body_bytes: NonZeroUsize,
    pub response_body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub local_audience: String,
    pub required_scopes: Vec<String>,
    pub cache_limits: EmbeddingCacheLimits,
}
fn input_name(input: InputType) -> &'static str {
    match input {
        InputType::Query => "query",
        InputType::Document => "document",
    }
}
struct EmbeddingsState {
    control: Arc<Control>,
    config: EmbeddingsHttpConfig,
    backend: Arc<EmbeddingBackend>,
    space_id: HeaderValue,
}
impl EmbeddingsHttpConfig {
    /// The vector space identity: SHA-256 over the model, its revision, the recipe and the
    /// dimensions, in lowercase hex. Graphit Code derives the same value for its vectors.
    pub fn space_id(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"graphit.embedding.vector-space.v1\0");
        for value in [
            "graphit-embeddings-v1",
            &self.model,
            &self.model_revision,
            &self.recipe,
        ] {
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
        hash.update((self.dimensions.get() as u32).to_le_bytes());
        hex::encode(hash.finalize())
    }
}
/// `POST /v1/embeddings`, with the embedding cache in the control's database.
pub fn embeddings_router(
    control: Arc<Control>,
    config: EmbeddingsHttpConfig,
    backend: Arc<EmbeddingBackend>,
) -> Result<Router, broker_control::Error> {
    if [&config.model, &config.model_revision, &config.recipe]
        .iter()
        .any(|value| {
            value.is_empty()
                || value.trim() != value.as_str()
                || value.chars().any(char::is_control)
        })
        || !crate::http::valid_timeout(config.request_timeout)
        || config.dimensions != config.cache_limits.dimensions
        || config.dimensions.get() != backend.dimensions()
        || config.max_batch.get() > config.cache_limits.max_entries.get()
        || config.local_audience.trim().is_empty()
        || config
            .required_scopes
            .iter()
            .any(|scope| scope.trim().is_empty())
    {
        return Err(broker_control::Error::configuration());
    }
    for bytes in [
        config.request_body_bytes.get(),
        config.response_body_bytes.get(),
        config.max_input_bytes.get(),
    ] {
        if bytes > isize::MAX as usize {
            return Err(broker_control::Error::configuration());
        }
    }
    let metadata = backend
        .protocol()
        .len()
        .checked_add(backend.model().len())
        .and_then(|n| n.checked_add(config.model_revision.len()))
        .and_then(|n| n.checked_add("document".len()))
        .ok_or_else(broker_control::Error::configuration)?;
    if metadata > config.cache_limits.metadata_bytes.get() {
        return Err(broker_control::Error::configuration());
    }
    let space_id = HeaderValue::from_str(&config.space_id())
        .map_err(|_| broker_control::Error::configuration())?;
    config
        .cache_limits
        .validate()
        .map_err(|_| broker_control::Error::configuration())?;
    let state = EmbeddingsState {
        control: Arc::new(control.with_timeout(config.request_timeout)),
        config,
        backend,
        space_id,
    };
    Ok(Router::new()
        .route("/v1/embeddings", post(handle))
        .with_state(Arc::new(state)))
}
pub fn disabled_embeddings_router() -> Router {
    Router::new().route("/v1/embeddings", post(disabled))
}
async fn disabled() -> Response {
    WireError::Disabled.into_response()
}

async fn handle(State(state): State<Arc<EmbeddingsState>>, request: Request) -> Response {
    let original = Instant::now() + state.config.request_timeout;
    let result = serve(&state, request, original).await;
    result.unwrap_or_else(IntoResponse::into_response)
}
async fn serve(
    state: &EmbeddingsState,
    request: Request,
    original: Instant,
) -> Result<Response, WireError> {
    let authorization =
        crate::http::optional_bearer(request.headers()).map_err(|()| WireError::Authentication)?;
    let raw = authorization.as_ref().map(|value| value.token());
    let mut proof = state
        .control
        .admit_model(
            ModelKind::Embeddings,
            raw,
            &state.config.local_audience,
            &state.config.required_scopes,
            original,
        )
        .await
        .map_err(WireError::admission)?;
    check_owner(&state.backend, &mut proof)?;
    if state.backend.closed() {
        return Err(WireError::Upstream);
    }
    let read = tokio::time::timeout_at(
        proof.deadline().into(),
        axum::body::to_bytes(request.into_body(), state.config.request_body_bytes.get()),
    )
    .await;
    check_owner(&state.backend, &mut proof)?;
    let bytes = read
        .map_err(|_| WireError::Upstream)?
        .map_err(|_| WireError::BodyTooLarge)?;
    let request = request::decode(&bytes, &state.config, &mut proof)?;
    pipeline(state, request, proof).await
}
fn check(proof: &mut ModelAdmission) -> Result<(), WireError> {
    proof.check().map_err(WireError::admission)
}
fn check_owner(backend: &EmbeddingBackend, proof: &mut ModelAdmission) -> Result<(), WireError> {
    check(proof)?;
    if backend.closed() {
        return Err(WireError::Upstream);
    }
    Ok(())
}
fn namespace(state: &EmbeddingsState, input: InputType) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [
        "graphit-embedding-cache-v1",
        state.backend.protocol(),
        state.backend.source_identity(),
        state.backend.model(),
        &state.config.model,
        &state.config.model_revision,
        &state.config.recipe,
        &state.config.dimensions.to_string(),
        if state.backend.send_dimensions() {
            "true"
        } else {
            "false"
        },
        input_name(input),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}
async fn pipeline(
    state: &EmbeddingsState,
    request: request::Decoded,
    mut proof: ModelAdmission,
) -> Result<Response, WireError> {
    let mut unique = Vec::new();
    let mut positions = HashMap::new();
    let mut order = Vec::new();
    let mut keys = Vec::new();
    let compatibility = namespace(state, request.input_type);
    for text in request.inputs {
        check_owner(&state.backend, &mut proof)?;
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        let index = match positions.entry(digest) {
            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let index = unique.len();
                entry.insert(index);
                unique.push(Some(text));
                keys.push(EmbeddingCacheKey::new(compatibility, digest));
                index
            }
        };
        order.push(index);
    }
    let cached = until(
        proof.deadline(),
        state
            .control
            .read_embeddings(state.config.cache_limits, &keys),
    )
    .await;
    // Preserve a non-temporal SQL/COMMIT failure before checking later proof expiry.
    let mut vectors = cache_result(cached, &mut proof)?;
    let mut misses = Vec::new();
    let mut texts = Vec::new();
    for (index, vector) in vectors.iter().enumerate() {
        if vector.is_none() {
            misses.push(index);
            texts.push(unique[index].take().expect("unique input retained"));
        }
    }
    let hit = misses.is_empty();
    let mut usage = Vec::new();
    let mut first_failure = None;
    if !hit {
        check_owner(&state.backend, &mut proof)?;
        let outcome = state
            .backend
            .embed(texts, request.input_type, proof.deadline())
            .await;
        usage = outcome.usage;
        first_failure = outcome.failure;
        // An already-observed non-temporal upstream error remains first, but the
        // authority boundary still prevents persisting any later completion.
        if let Err(error) = check_owner(&state.backend, &mut proof) {
            return Err(first_failure
                .as_ref()
                .filter(|failure| !failure.temporal())
                .map_or(error, |_| WireError::Upstream));
        }
        let mut inserted = Vec::new();
        for (index, vector) in outcome.entries {
            let Some(&position) = misses.get(index) else {
                return Err(WireError::Upstream);
            };
            if vectors[position].is_some()
                || vector.len() != state.config.dimensions.get()
                || vector.iter().any(|v| !v.is_finite())
            {
                return Err(WireError::Upstream);
            }
            vectors[position] = Some(vector);
            inserted.push(position);
        }
        if !inserted.is_empty() {
            if let Err(error) = check_owner(&state.backend, &mut proof) {
                return Err(first_failure.map_or(error, |_| WireError::Upstream));
            }
            let provenance = EmbeddingCacheProvenance {
                provider: state.backend.protocol(),
                revision: &state.config.model_revision,
                model: state.backend.model(),
                input_type: input_name(request.input_type),
            };
            let entries: Vec<_> = inserted
                .into_iter()
                .map(|index| EmbeddingCacheEntry {
                    key: keys[index],
                    provenance,
                    vector: vectors[index]
                        .as_deref()
                        .expect("validated vector retained"),
                })
                .collect();
            let written = until(
                proof.deadline(),
                state
                    .control
                    .insert_embeddings(state.config.cache_limits, &entries),
            )
            .await;
            if let Err(error) = cache_result(written, &mut proof) {
                return Err(first_failure.map_or(error, |_| WireError::Upstream));
            }
        }
    }
    if first_failure.is_some() {
        return Err(WireError::Upstream);
    }
    if vectors.iter().any(Option::is_none) {
        return Err(WireError::Upstream);
    }
    check_owner(&state.backend, &mut proof)?;
    let data: Vec<_> = order
        .into_iter()
        .enumerate()
        .map(|(index, position)| EmbeddingRow {
            object: "embedding",
            embedding: vectors[position].as_deref().expect("complete batch"),
            index,
        })
        .collect();
    let response = Success {
        object: "list",
        data,
        model: &state.config.model,
        usage: match usage.as_slice() {
            [] => None,
            [one] => Some(ObservedUsage::Single(one)),
            many => Some(ObservedUsage::Batches(many)),
        },
    };
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        maximum: state.config.response_body_bytes.get(),
        proof: &mut proof,
        backend: &state.backend,
        failure: None,
    };
    if serde_json::to_writer(&mut writer, &response).is_err() {
        return Err(writer.failure.unwrap_or(WireError::Upstream));
    }
    let bytes = writer.bytes;
    check_owner(&state.backend, &mut proof)?;
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert("x-graphit-space-id", state.space_id.clone());
    response.headers_mut().insert(
        "x-graphit-cache",
        HeaderValue::from_static(if hit { "HIT" } else { "MISS" }),
    );
    Ok(response)
}
/// A cache operation never outlives the caller's authentication.
async fn until<T>(
    deadline: std::time::Instant,
    work: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout_at(deadline.into(), work)
        .await
        .unwrap_or_else(|_| Err(Error::deadline()))
}
fn cache_result<T>(result: Result<T, Error>, proof: &mut ModelAdmission) -> Result<T, WireError> {
    match result {
        Ok(value) => {
            check(proof)?;
            Ok(value)
        }
        Err(error) if error.code == "deadline" => {
            check(proof)?;
            Err(WireError::Upstream)
        }
        Err(_) => Err(WireError::Upstream),
    }
}
#[derive(Serialize)]
struct Success<'a> {
    object: &'static str,
    data: Vec<EmbeddingRow<'a>>,
    model: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<ObservedUsage<'a>>,
}
#[derive(Serialize)]
#[serde(untagged)]
enum ObservedUsage<'a> {
    Single(&'a RawValue),
    Batches(&'a [Box<RawValue>]),
}
#[derive(Serialize)]
struct EmbeddingRow<'a> {
    object: &'static str,
    embedding: &'a [f32],
    index: usize,
}
struct BoundedWriter<'a> {
    bytes: Vec<u8>,
    maximum: usize,
    proof: &'a mut ModelAdmission,
    backend: &'a EmbeddingBackend,
    failure: Option<WireError>,
}
impl Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(error) = check_owner(self.backend, self.proof) {
            self.failure.get_or_insert(error);
            return Err(io::Error::other("embedding operation expired"));
        }
        let end = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .filter(|end| *end <= self.maximum)
            .ok_or_else(|| io::Error::other("embedding response exceeds its bound"))?;
        self.bytes
            .try_reserve(end - self.bytes.len())
            .map_err(|_| io::Error::other("embedding response allocation failed"))?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned with Graphit Code: the same inputs give the same vector space identity.
    #[test]
    fn space_id_matches_the_client_formula() {
        let limits = EmbeddingCacheLimits {
            dimensions: NonZeroUsize::new(768).unwrap(),
            max_entries: NonZeroUsize::new(1).unwrap(),
            vector_json_bytes: NonZeroUsize::new(1).unwrap(),
            metadata_bytes: NonZeroUsize::new(1).unwrap(),
        };
        let config = EmbeddingsHttpConfig {
            model: "embeddinggemma-2".into(),
            model_revision: "r1".into(),
            recipe: "gemma-retrieval".into(),
            dimensions: limits.dimensions,
            max_batch: limits.max_entries,
            max_input_bytes: limits.max_entries,
            request_body_bytes: limits.max_entries,
            response_body_bytes: limits.max_entries,
            request_timeout: Duration::from_secs(1),
            local_audience: "api".into(),
            required_scopes: Vec::new(),
            cache_limits: limits,
        };
        assert_eq!(
            config.space_id(),
            "9764a330bf9106bd5ac7911874dad4430bd01fbdc24914a76757ff61bf9abae3"
        );
    }
}
