//! `POST /v1/embeddings`: authenticated, cached embeddings from the configured provider.
//!
//! Each request embeds only what nothing else has: identical inputs of one request are sent
//! once, inputs already in the persistent cache are read from it, and inputs a concurrent
//! request of this replica is already embedding are awaited from that request. Only the
//! rest goes to the provider; its vectors are stored and the answer keeps the request order.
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
    Control, EmbeddingCache, EmbeddingCacheEntry, EmbeddingCacheSettings, EmbeddingCounters,
    EmbeddingInputType, EmbeddingSpace, Error, ModelAdmission, ModelKind,
};
use broker_models::{EmbeddingBackend, InputType};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, Write},
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

#[derive(Clone)]
pub struct EmbeddingsHttpConfig {
    pub model: String,
    pub model_revision: String,
    pub recipe: String,
    pub dimensions: NonZeroUsize,
    pub max_batch: NonZeroUsize,
    /// Total input bytes of one request.
    pub max_input_bytes: NonZeroUsize,
    /// The model's input window in tokens, published in discovery for clients that split.
    pub max_input_tokens: NonZeroUsize,
    pub request_body_bytes: NonZeroUsize,
    pub response_body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub local_audience: String,
    pub required_scopes: Vec<String>,
    pub cache: EmbeddingCacheSettings,
}
fn cache_input(input: InputType) -> EmbeddingInputType {
    match input {
        InputType::Query => EmbeddingInputType::Query,
        InputType::Document => EmbeddingInputType::Document,
    }
}
type FlightKey = (EmbeddingInputType, [u8; 32]);
/// `None` while the leading request works, then `Some(None)` on failure or the vector.
type Flight = Option<Option<Arc<Embedded>>>;
struct Embedded {
    vector: Vec<f32>,
    tokens: Option<u64>,
}
struct EmbeddingsState {
    control: Arc<Control>,
    config: EmbeddingsHttpConfig,
    backend: Arc<EmbeddingBackend>,
    cache: Arc<EmbeddingCache>,
    space: EmbeddingSpace,
    space_id: HeaderValue,
    /// Inputs a request of this replica is embedding now, by flight id.
    flights: Mutex<HashMap<FlightKey, (u64, watch::Receiver<Flight>)>>,
    next_flight: AtomicU64,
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
    /// The cache space of this configuration over `backend`: besides the public space, the
    /// provider protocol, its endpoints (or local manifest digest), the provider model and
    /// whether the width is requested. Any change starts an empty space.
    pub fn cache_space(&self, backend: &EmbeddingBackend) -> EmbeddingSpace {
        let mut hash = Sha256::new();
        for part in [
            "graphit-embedding-cache-v2",
            backend.protocol(),
            backend.source_identity(),
            backend.model(),
            &self.model,
            &self.model_revision,
            &self.recipe,
            &self.dimensions.to_string(),
            if backend.send_dimensions() {
                "true"
            } else {
                "false"
            },
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        EmbeddingSpace {
            hash: hash.finalize().into(),
            space_id: self.space_id(),
            protocol: backend.protocol().to_owned(),
            model: self.model.clone(),
            revision: self.model_revision.clone(),
            recipe: self.recipe.clone(),
            dimensions: self.dimensions.get(),
        }
    }
}
/// `POST /v1/embeddings` over `cache`, which the caller flushes and sweeps
/// ([`EmbeddingCache::run`]).
pub fn embeddings_router(
    control: Arc<Control>,
    config: EmbeddingsHttpConfig,
    backend: Arc<EmbeddingBackend>,
    cache: Arc<EmbeddingCache>,
) -> Result<Router, broker_control::Error> {
    if [&config.model, &config.model_revision, &config.recipe]
        .iter()
        .any(|value| {
            value.is_empty()
                || value.trim() != value.as_str()
                || value.chars().any(char::is_control)
        })
        || !crate::http::valid_timeout(config.request_timeout)
        || config.dimensions.get() != backend.dimensions()
        || config.local_audience.trim().is_empty()
        || config
            .required_scopes
            .iter()
            .any(|scope| scope.trim().is_empty())
        || cache.settings() != config.cache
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
    let space_id = HeaderValue::from_str(&config.space_id())
        .map_err(|_| broker_control::Error::configuration())?;
    let state = EmbeddingsState {
        control: Arc::new(control.with_timeout(config.request_timeout)),
        space: config.cache_space(&backend),
        config,
        backend,
        cache,
        space_id,
        flights: Mutex::default(),
        next_flight: AtomicU64::new(0),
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

/// Where one distinct input's vector came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Cache,
    Shared,
    Upstream,
}
/// The inputs this request embeds for every request of the replica. Dropping it ends the
/// flights: followers of a flight that never published retry on their own.
struct Lead<'a> {
    state: &'a EmbeddingsState,
    flights: Vec<(usize, FlightKey, u64, watch::Sender<Flight>)>,
}
impl Lead<'_> {
    fn publish(&self, index: usize, value: &Arc<Embedded>) {
        if let Some((.., sender)) = self.flights.iter().find(|flight| flight.0 == index) {
            sender.send_replace(Some(Some(value.clone())));
        }
    }
}
impl Drop for Lead<'_> {
    fn drop(&mut self) {
        let mut flights = self.state.flights.lock().expect("embedding flights lock");
        for (_, key, id, _) in &self.flights {
            if flights.get(key).is_some_and(|(owner, _)| owner == id) {
                flights.remove(key);
            }
        }
    }
}
/// Takes the lead for every input of `pending` nobody is embedding, and follows the rest.
fn register<'a>(
    state: &'a EmbeddingsState,
    input_type: EmbeddingInputType,
    digests: &[[u8; 32]],
    pending: &[usize],
) -> (Lead<'a>, Vec<(usize, watch::Receiver<Flight>)>) {
    let mut lead = Lead {
        state,
        flights: Vec::new(),
    };
    let mut follow = Vec::new();
    let mut flights = state.flights.lock().expect("embedding flights lock");
    for &index in pending {
        let key = (input_type, digests[index]);
        if let Some((_, receiver)) = flights.get(&key) {
            follow.push((index, receiver.clone()));
            continue;
        }
        let id = state.next_flight.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = watch::channel(None);
        flights.insert(key, (id, receiver));
        lead.flights.push((index, key, id, sender));
    }
    (lead, follow)
}

async fn pipeline(
    state: &EmbeddingsState,
    request: request::Decoded,
    mut proof: ModelAdmission,
) -> Result<Response, WireError> {
    let input_type = cache_input(request.input_type);
    let mut texts: Vec<Option<String>> = Vec::new();
    let mut lengths = Vec::new();
    let mut digests = Vec::new();
    let mut positions = HashMap::new();
    let mut order = Vec::new();
    for text in request.inputs {
        check_owner(&state.backend, &mut proof)?;
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        let index = *positions.entry(digest).or_insert_with(|| {
            lengths.push(text.len() as u64);
            digests.push(digest);
            texts.push(Some(text));
            texts.len() - 1
        });
        order.push(index);
    }
    let mut results: Vec<Option<(Arc<Embedded>, Source)>> = vec![None; texts.len()];
    let mut usage = Vec::new();
    // A follower whose leader failed retries; three rounds bound a chain of failures.
    for _ in 0..3 {
        let pending: Vec<usize> = (0..texts.len()).filter(|i| results[*i].is_none()).collect();
        if pending.is_empty() {
            break;
        }
        let (lead, follow) = register(state, input_type, &digests, &pending);
        if !lead.flights.is_empty() {
            lead_inputs(
                state,
                &lead,
                &mut proof,
                &digests,
                &mut texts,
                &mut results,
                &mut usage,
            )
            .await?;
            // The vectors are stored now: later requests find them in the cache.
            drop(lead);
        }
        for (index, mut receiver) in follow {
            let waited = tokio::time::timeout_at(
                proof.deadline().into(),
                receiver.wait_for(Option::is_some),
            )
            .await;
            let Ok(flight) = waited else {
                check(&mut proof)?;
                return Err(WireError::Upstream);
            };
            if let Ok(flight) = flight
                && let Some(Some(value)) = flight.as_ref()
            {
                results[index] = Some((value.clone(), Source::Shared));
            }
        }
    }
    let Some(results) = results.into_iter().collect::<Option<Vec<_>>>() else {
        return Err(WireError::Upstream);
    };
    check_owner(&state.backend, &mut proof)?;
    let counters = count(&order, &lengths, &results);
    state.cache.record(&state.space, counters);
    tracing::debug!(
        space = %state.space.space_id,
        inputs = counters.inputs,
        hits = counters.hits,
        shared = counters.shared,
        duplicates = counters.duplicates,
        misses = counters.misses,
        upstream_bytes = counters.upstream_bytes,
        upstream_tokens = counters.upstream_tokens,
        saved_bytes = counters.saved_bytes,
        saved_tokens = counters.saved_tokens,
        "embeddings request"
    );
    let data: Vec<_> = order
        .iter()
        .enumerate()
        .map(|(index, position)| EmbeddingRow {
            object: "embedding",
            embedding: &results[*position].0.vector,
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
    let sent = counters.misses > 0;
    response.headers_mut().insert(
        "x-graphit-cache",
        HeaderValue::from_static(if sent { "MISS" } else { "HIT" }),
    );
    Ok(response)
}

/// Embeds the inputs `lead` owns: from the cache, else from the provider, storing new
/// vectors before the lead ends. Followers get each vector as soon as it is known.
async fn lead_inputs(
    state: &EmbeddingsState,
    lead: &Lead<'_>,
    proof: &mut ModelAdmission,
    digests: &[[u8; 32]],
    texts: &mut [Option<String>],
    results: &mut [Option<(Arc<Embedded>, Source)>],
    usage: &mut Vec<Box<RawValue>>,
) -> Result<(), WireError> {
    check_owner(&state.backend, proof)?;
    let owned: Vec<usize> = lead.flights.iter().map(|flight| flight.0).collect();
    let keys: Vec<[u8; 32]> = owned.iter().map(|index| digests[*index]).collect();
    let input_type = lead.flights[0].1.0;
    let cached = until(
        proof.deadline(),
        state.cache.lookup(&state.space, input_type, &keys),
    )
    .await;
    // Preserve a non-temporal SQL/COMMIT failure before checking later proof expiry.
    let cached = cache_result(cached, proof)?;
    let mut misses = Vec::new();
    for (index, hit) in owned.into_iter().zip(cached) {
        match hit {
            Some(hit) => {
                if hit.vector.len() != state.config.dimensions.get() {
                    return Err(WireError::Upstream);
                }
                let value = Arc::new(Embedded {
                    vector: hit.vector,
                    tokens: hit.tokens,
                });
                lead.publish(index, &value);
                results[index] = Some((value, Source::Cache));
            }
            None => misses.push(index),
        }
    }
    if misses.is_empty() {
        return Ok(());
    }
    check_owner(&state.backend, proof)?;
    let sent: Vec<String> = misses
        .iter()
        .map(|index| texts[*index].take().expect("input text retained"))
        .collect();
    let input = match input_type {
        EmbeddingInputType::Query => InputType::Query,
        EmbeddingInputType::Document => InputType::Document,
    };
    let outcome = state.backend.embed(sent, input, proof.deadline()).await;
    usage.extend(outcome.usage.iter().cloned());
    let first_failure = outcome.failure.clone();
    // An already-observed non-temporal upstream error remains first, but the
    // authority boundary still prevents persisting any later completion.
    if let Err(error) = check_owner(&state.backend, proof) {
        return Err(first_failure
            .as_ref()
            .filter(|failure| !failure.temporal())
            .map_or(error, |_| WireError::Upstream));
    }
    let mut inserted = Vec::new();
    for (sent_index, vector) in &outcome.entries {
        let Some(&index) = misses.get(*sent_index) else {
            return Err(WireError::Upstream);
        };
        if results[index].is_some()
            || vector.len() != state.config.dimensions.get()
            || vector.iter().any(|v| !v.is_finite())
        {
            return Err(WireError::Upstream);
        }
        results[index] = Some((
            Arc::new(Embedded {
                vector: vector.clone(),
                tokens: outcome.tokens_of(*sent_index),
            }),
            Source::Upstream,
        ));
        inserted.push(index);
    }
    if !inserted.is_empty() {
        if let Err(error) = check_owner(&state.backend, proof) {
            return Err(first_failure.map_or(error, |_| WireError::Upstream));
        }
        for index in &inserted {
            if let Some((value, _)) = &results[*index] {
                lead.publish(*index, value);
            }
        }
        let entries: Vec<_> = inserted
            .iter()
            .filter_map(|index| {
                let (value, _) = results[*index].as_ref()?;
                Some(EmbeddingCacheEntry {
                    input: digests[*index],
                    vector: &value.vector,
                    tokens: value.tokens,
                })
            })
            .collect();
        let written = until(
            proof.deadline(),
            state.cache.store(&state.space, input_type, &entries),
        )
        .await;
        if let Err(error) = cache_result(written, proof) {
            return Err(first_failure.map_or(error, |_| WireError::Upstream));
        }
    }
    if first_failure.is_some() {
        return Err(WireError::Upstream);
    }
    Ok(())
}

/// The counters of one answered request, `order` mapping each input to its distinct input.
fn count(
    order: &[usize],
    lengths: &[u64],
    results: &[(Arc<Embedded>, Source)],
) -> EmbeddingCounters {
    let mut counters = EmbeddingCounters {
        requests: 1,
        inputs: order.len() as u64,
        ..EmbeddingCounters::default()
    };
    let mut seen = vec![false; results.len()];
    for &index in order {
        let (bytes, tokens) = (lengths[index], results[index].0.tokens.unwrap_or(0));
        let source = if std::mem::replace(&mut seen[index], true) {
            counters.duplicates += 1;
            None
        } else {
            Some(results[index].1)
        };
        match source {
            Some(Source::Upstream) => {
                counters.misses += 1;
                counters.upstream_bytes += bytes;
                counters.upstream_tokens += tokens;
                continue;
            }
            Some(Source::Cache) => counters.hits += 1,
            Some(Source::Shared) => counters.shared += 1,
            None => {}
        }
        counters.saved_bytes += bytes;
        counters.saved_tokens += tokens;
    }
    counters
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

    fn config() -> EmbeddingsHttpConfig {
        let n = |v| NonZeroUsize::new(v).unwrap();
        EmbeddingsHttpConfig {
            model: "embeddinggemma-2".into(),
            model_revision: "r1".into(),
            recipe: "gemma-retrieval".into(),
            dimensions: n(768),
            max_batch: n(1),
            max_input_bytes: n(1),
            max_input_tokens: n(2048),
            request_body_bytes: n(1),
            response_body_bytes: n(1),
            request_timeout: Duration::from_secs(1),
            local_audience: "api".into(),
            required_scopes: Vec::new(),
            cache: EmbeddingCacheSettings::default(),
        }
    }

    /// Pinned with Graphit Code: the same inputs give the same vector space identity.
    #[test]
    fn space_id_matches_the_client_formula() {
        assert_eq!(
            config().space_id(),
            "9764a330bf9106bd5ac7911874dad4430bd01fbdc24914a76757ff61bf9abae3"
        );
    }

    #[test]
    fn counters_split_every_input_by_where_its_vector_came_from() {
        let value = |tokens| {
            Arc::new(Embedded {
                vector: vec![0.0],
                tokens,
            })
        };
        let results = [
            (value(Some(3)), Source::Upstream),
            (value(Some(5)), Source::Cache),
            (value(None), Source::Shared),
        ];
        let counters = count(&[0, 1, 0, 2, 1], &[10, 20, 30], &results);
        assert_eq!(
            counters,
            EmbeddingCounters {
                requests: 1,
                inputs: 5,
                hits: 1,
                shared: 1,
                duplicates: 2,
                misses: 1,
                saved_bytes: 20 + 10 + 30 + 20,
                saved_tokens: 5 + 3 + 5,
                upstream_bytes: 10,
                upstream_tokens: 3,
            }
        );
    }
}
