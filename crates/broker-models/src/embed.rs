//! Embedding providers: OpenAI-shaped, Cohere, Voyage and Google over HTTP, or a local GGUF.
use crate::{Error, HttpClient, InputType, LocalModel, bounded, hex};
use http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Instant};
use tokio_util::sync::CancellationToken;

/// The Google model family. Gemini 2 takes the retrieval mode as a text prefix,
/// Gemini 1 as a `taskType`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoogleFamily {
    Gemini1,
    Gemini2,
}
impl GoogleFamily {
    /// The family of a Google model name.
    pub fn of(model: &str) -> Self {
        if model.to_ascii_lowercase().starts_with("gemini-embedding-2") {
            Self::Gemini2
        } else {
            Self::Gemini1
        }
    }
    /// The longest text prefix this family adds to an input.
    pub fn max_input_prefix_bytes(self) -> usize {
        match self {
            Self::Gemini1 => 0,
            Self::Gemini2 => GOOGLE_QUERY.len().max(GOOGLE_DOCUMENT.len()),
        }
    }
    fn prefix(self, input: InputType) -> &'static str {
        match (self, input) {
            (Self::Gemini1, _) => "",
            (Self::Gemini2, InputType::Query) => GOOGLE_QUERY,
            (Self::Gemini2, InputType::Document) => GOOGLE_DOCUMENT,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Gemini1 => "gemini1",
            Self::Gemini2 => "gemini2",
        }
    }
}
const GOOGLE_QUERY: &str = "task: search result | query: ";
const GOOGLE_DOCUMENT: &str = "title: none | text: ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Protocol {
    OpenAi,
    Cohere,
    Voyage,
    Google(GoogleFamily),
}
impl Protocol {
    fn parse(name: &str, family: Option<GoogleFamily>) -> Result<Self, Error> {
        Ok(match name {
            "openai" | "openai-embeddings-v1" | "openai-compatible" => Self::OpenAi,
            "cohere" | "cohere-embed-v2" => Self::Cohere,
            "voyage" | "voyage-embeddings-v1" => Self::Voyage,
            "google" | "google-embed-content-v1beta" | "gemini" | "gemini-embed-content-v1beta" => {
                Self::Google(family.ok_or(Error::Invalid)?)
            }
            _ => return Err(Error::Invalid),
        })
    }
}

/// A remote embedding provider.
pub struct RemoteEmbeddings {
    pub client: HttpClient,
    /// The configured protocol name, such as `openai-compatible` or `gemini`.
    pub protocol: String,
    /// The provider endpoint; for Google, the `:embedContent` endpoint.
    pub endpoint: String,
    /// Google only: the `:batchEmbedContents` endpoint of the same model.
    pub batch_endpoint: Option<String>,
    /// The provider model; for Google, `models/<name>`.
    pub model: String,
    pub dimensions: usize,
    /// Sent as the requested output width (OpenAI and Google only).
    pub request_dimensions: Option<usize>,
    pub google_family: Option<GoogleFamily>,
    /// Authentication headers; the content type is set by the protocol.
    pub headers: HeaderMap,
    /// Texts per provider request.
    pub max_batch: usize,
    /// Total input bytes of one call, including any protocol prefixes.
    pub max_input_bytes: usize,
}
impl RemoteEmbeddings {
    pub(crate) fn validate(&mut self) -> Result<Protocol, Error> {
        self.protocol = self.protocol.trim().to_ascii_lowercase();
        let protocol = Protocol::parse(&self.protocol, self.google_family)?;
        let google = matches!(protocol, Protocol::Google(_));
        if self.endpoint.trim().is_empty()
            || self.model.trim().is_empty()
            || self.dimensions == 0
            || self.max_batch == 0
            || self.max_input_bytes == 0
            || self.headers.contains_key(header::CONTENT_TYPE)
            || (!google && (self.google_family.is_some() || self.batch_endpoint.is_some()))
            || (!matches!(protocol, Protocol::OpenAi | Protocol::Google(_))
                && self.request_dimensions.is_some())
            || self
                .request_dimensions
                .is_some_and(|width| width != self.dimensions)
        {
            return Err(Error::Invalid);
        }
        self.client.check_endpoint(&self.endpoint)?;
        if google {
            let batch = self.batch_endpoint.as_deref().ok_or(Error::Invalid)?;
            self.client.check_endpoint(batch)?;
            let name = self.model.strip_prefix("models/").ok_or(Error::Invalid)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !self
                    .endpoint
                    .ends_with(&format!("/{}:embedContent", self.model))
                || !batch.ends_with(&format!("/{}:batchEmbedContents", self.model))
            {
                return Err(Error::Invalid);
            }
        }
        // Send a batch only when its request body can fit.
        self.max_batch = self.max_batch.min(2048);
        Ok(protocol)
    }

    /// Embeds `texts` in batches. Vectors of completed batches survive a later failure.
    pub(crate) async fn embed(
        &self,
        protocol: Protocol,
        texts: &[String],
        input: InputType,
        deadline: Instant,
    ) -> Outcome {
        let mut outcome = Outcome::default();
        let prefix = match protocol {
            Protocol::Google(family) => family.prefix(input),
            _ => "",
        };
        let total = texts
            .iter()
            .map(|text| text.len() + prefix.len())
            .sum::<usize>();
        if total > self.max_input_bytes {
            outcome.failure = Some(Error::Limit);
            return outcome;
        }
        // Encode every batch before sending any, so a size limit fails without effects.
        let mut batches = Vec::new();
        for chunk in texts.chunks(self.max_batch) {
            match self.encode(protocol, chunk, input, prefix) {
                Ok(body) if body.len() <= self.client.request_body_bytes() => {
                    batches.push((chunk.len(), body))
                }
                Ok(_) => outcome.failure = Some(Error::Limit),
                Err(error) => outcome.failure = Some(error),
            }
            if outcome.failure.is_some() {
                return outcome;
            }
        }
        outcome.tokens = vec![None; texts.len()];
        for (count, body) in batches {
            let url = match protocol {
                Protocol::Google(_) if count > 1 => self.batch_endpoint.as_deref().unwrap_or(""),
                _ => &self.endpoint,
            };
            let sent = bounded(deadline, self.client.post_json(url, &self.headers, body)).await;
            let decoded = sent.and_then(|bytes| {
                decode(&bytes, count, self.dimensions, Format::of(protocol, count))
            });
            let decoded = match decoded {
                Ok(decoded) => decoded,
                Err(error) => {
                    outcome.failure = Some(error);
                    break;
                }
            };
            let offset = outcome.next;
            outcome.next += count;
            outcome.entries.extend(
                decoded
                    .entries
                    .into_iter()
                    .map(|(index, vector)| (offset + index, vector)),
            );
            if let Some(total) = decoded.usage.as_deref().and_then(total_tokens) {
                let weights: Vec<u64> = texts[offset..offset + count]
                    .iter()
                    .map(|text| (text.len() + prefix.len()) as u64)
                    .collect();
                for (slot, share) in outcome.tokens[offset..offset + count]
                    .iter_mut()
                    .zip(apportion(total, &weights))
                {
                    *slot = Some(share);
                }
            }
            outcome.usage.extend(decoded.usage);
            if decoded.failure.is_some() {
                outcome.failure = decoded.failure;
                break;
            }
        }
        outcome
    }

    fn encode(
        &self,
        protocol: Protocol,
        texts: &[String],
        input: InputType,
        prefix: &str,
    ) -> Result<Vec<u8>, Error> {
        let encoded = match protocol {
            Protocol::OpenAi => serde_json::to_vec(&OpenAiRequest {
                model: &self.model,
                input: texts,
                encoding_format: "float",
                dimensions: self.request_dimensions,
            }),
            Protocol::Cohere => serde_json::to_vec(&CohereRequest {
                model: &self.model,
                texts,
                input_type: match input {
                    InputType::Query => "search_query",
                    InputType::Document => "search_document",
                },
                embedding_types: ["float"],
            }),
            Protocol::Voyage => serde_json::to_vec(&VoyageRequest {
                model: &self.model,
                input: texts,
                input_type: match input {
                    InputType::Query => "query",
                    InputType::Document => "document",
                },
                output_dtype: "float",
            }),
            Protocol::Google(family) => {
                let config = GoogleConfig {
                    output_dimensionality: self.request_dimensions,
                    task_type: (family == GoogleFamily::Gemini1).then_some(match input {
                        InputType::Query => "RETRIEVAL_QUERY",
                        InputType::Document => "RETRIEVAL_DOCUMENT",
                    }),
                };
                let texts: Vec<String> = texts.iter().map(|t| format!("{prefix}{t}")).collect();
                let content = |text| GoogleContent {
                    parts: [GooglePart { text }],
                };
                if let [text] = texts.as_slice() {
                    serde_json::to_vec(&GoogleSingle {
                        content: content(text),
                        config: &config,
                    })
                } else {
                    serde_json::to_vec(&GoogleBatch {
                        requests: texts
                            .iter()
                            .map(|text| GoogleItem {
                                model: &self.model,
                                content: content(text),
                                config: &config,
                            })
                            .collect(),
                    })
                }
            }
        };
        encoded.map_err(|_| Error::Invalid)
    }
}

#[derive(Serialize)]
struct OpenAiRequest<'a> {
    model: &'a str,
    input: &'a [String],
    encoding_format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<usize>,
}
#[derive(Serialize)]
struct CohereRequest<'a> {
    model: &'a str,
    texts: &'a [String],
    input_type: &'static str,
    embedding_types: [&'static str; 1],
}
#[derive(Serialize)]
struct VoyageRequest<'a> {
    model: &'a str,
    input: &'a [String],
    input_type: &'static str,
    output_dtype: &'static str,
}
#[derive(Serialize)]
struct GooglePart<'a> {
    text: &'a str,
}
#[derive(Serialize)]
struct GoogleContent<'a> {
    parts: [GooglePart<'a>; 1],
}
#[derive(Serialize)]
struct GoogleConfig {
    #[serde(
        rename = "outputDimensionality",
        skip_serializing_if = "Option::is_none"
    )]
    output_dimensionality: Option<usize>,
    #[serde(rename = "taskType", skip_serializing_if = "Option::is_none")]
    task_type: Option<&'static str>,
}
#[derive(Serialize)]
struct GoogleSingle<'a> {
    content: GoogleContent<'a>,
    #[serde(rename = "embedContentConfig")]
    config: &'a GoogleConfig,
}
#[derive(Serialize)]
struct GoogleItem<'a> {
    model: &'a str,
    content: GoogleContent<'a>,
    #[serde(rename = "embedContentConfig")]
    config: &'a GoogleConfig,
}
#[derive(Serialize)]
struct GoogleBatch<'a> {
    requests: Vec<GoogleItem<'a>>,
}

/// The result of one embedding call: every complete vector by input position, the
/// provider usage objects, and the first failure, if any.
#[derive(Default)]
pub struct Outcome {
    pub entries: Vec<(usize, Vec<f32>)>,
    pub usage: Vec<Box<RawValue>>,
    /// The tokens of each input by position, when known: counted by a local model, or a
    /// provider's reported batch total shared out by input bytes. May be shorter than the input.
    pub tokens: Vec<Option<u64>>,
    pub failure: Option<Error>,
    next: usize,
}
impl Outcome {
    /// The tokens of the input at `index`, when known.
    pub fn tokens_of(&self, index: usize) -> Option<u64> {
        self.tokens.get(index).copied().flatten()
    }
}

/// The input tokens a provider usage object reports: OpenAI `prompt_tokens`/`total_tokens`,
/// Voyage `total_tokens`, Cohere `billed_units.input_tokens`, Google `promptTokenCount`.
fn total_tokens(usage: &RawValue) -> Option<u64> {
    let usage: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(usage.get()).ok()?;
    [
        "prompt_tokens",
        "total_tokens",
        "input_tokens",
        "promptTokenCount",
        "totalTokenCount",
        "tokens",
    ]
    .iter()
    .find_map(|key| usage.get(*key)?.as_u64())
}

/// Splits `total` in proportion to `weights` (largest remainder), summing exactly to `total`.
fn apportion(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|w| u128::from(*w)).sum();
    if sum == 0 {
        let count = weights.len().max(1) as u64;
        return (0..weights.len() as u64)
            .map(|i| total / count + u64::from(i < total % count))
            .collect();
    }
    let mut shares: Vec<(u64, u128, usize)> = weights
        .iter()
        .enumerate()
        .map(|(index, weight)| {
            let exact = u128::from(total) * u128::from(*weight);
            ((exact / sum) as u64, exact % sum, index)
        })
        .collect();
    let mut left = total - shares.iter().map(|s| s.0).sum::<u64>();
    let mut order: Vec<usize> = (0..shares.len()).collect();
    order.sort_by(|a, b| shares[*b].1.cmp(&shares[*a].1).then(a.cmp(b)));
    for index in order {
        if left == 0 {
            break;
        }
        shares[index].0 += 1;
        left -= 1;
    }
    shares.into_iter().map(|s| s.0).collect()
}
impl Outcome {
    fn failed(error: Error) -> Self {
        Self {
            failure: Some(error),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy)]
enum Format {
    /// `data: [{index, embedding}]` (OpenAI, Voyage).
    Indexed,
    /// `embeddings: {float: [[..]]}` (Cohere).
    Cohere,
    /// `embedding: {values}` (Google, one text).
    GoogleSingle,
    /// `embeddings: [{values}]` (Google, several texts).
    GoogleBatch,
}
impl Format {
    fn of(protocol: Protocol, count: usize) -> Self {
        match protocol {
            Protocol::OpenAi | Protocol::Voyage => Self::Indexed,
            Protocol::Cohere => Self::Cohere,
            Protocol::Google(_) if count == 1 => Self::GoogleSingle,
            Protocol::Google(_) => Self::GoogleBatch,
        }
    }
}
#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    data: Option<Vec<&'a RawValue>>,
    #[serde(borrow)]
    embeddings: Option<&'a RawValue>,
    #[serde(borrow)]
    embedding: Option<&'a RawValue>,
    #[serde(borrow)]
    usage: Option<&'a RawValue>,
    #[serde(borrow, rename = "usageMetadata")]
    usage_metadata: Option<&'a RawValue>,
    #[serde(borrow)]
    meta: Option<Meta<'a>>,
}
#[derive(Deserialize)]
struct Meta<'a> {
    #[serde(borrow)]
    billed_units: Option<&'a RawValue>,
}
#[derive(Deserialize)]
struct Float<'a> {
    #[serde(borrow)]
    float: Vec<&'a RawValue>,
}
#[derive(Deserialize)]
struct Indexed<'a> {
    index: usize,
    #[serde(borrow)]
    embedding: &'a RawValue,
}
#[derive(Deserialize)]
struct Values<'a> {
    #[serde(borrow)]
    values: &'a RawValue,
}
pub(crate) struct Decoded {
    pub(crate) entries: Vec<(usize, Vec<f32>)>,
    usage: Option<Box<RawValue>>,
    pub(crate) failure: Option<Error>,
}

/// Decodes one provider response for `count` texts. Valid, uniquely placed vectors are kept
/// even when other rows are invalid; the failure then reports the response as malformed.
fn decode(body: &[u8], count: usize, width: usize, format: Format) -> Result<Decoded, Error> {
    let response: Response<'_> = serde_json::from_slice(body).map_err(|_| Error::Shape)?;
    let usage = response
        .usage
        .or(response.usage_metadata)
        .or(response.meta.and_then(|meta| meta.billed_units))
        .map(RawValue::to_owned);
    let mut slots: Vec<Option<Vec<f32>>> = vec![None; count];
    let mut invalid = false;
    match format {
        Format::Indexed => {
            let mut seen = vec![false; count];
            for row in response.data.ok_or(Error::Shape)? {
                match serde_json::from_str::<Indexed<'_>>(row.get()) {
                    Ok(row) if row.index < count => {
                        let vector = vector(row.embedding, width);
                        invalid |= vector.is_none() || seen[row.index];
                        slots[row.index] = if seen[row.index] { None } else { vector };
                        seen[row.index] = true;
                    }
                    _ => invalid = true,
                }
            }
        }
        Format::Cohere | Format::GoogleBatch => {
            let rows = response.embeddings.ok_or(Error::Shape)?;
            let rows: Vec<&RawValue> = match format {
                Format::Cohere => {
                    serde_json::from_str::<Float<'_>>(rows.get())
                        .map_err(|_| Error::Shape)?
                        .float
                }
                _ => serde_json::from_str(rows.get()).map_err(|_| Error::Shape)?,
            };
            // Positions are meaningful only when the cardinality is exact.
            if rows.len() == count {
                for (slot, row) in slots.iter_mut().zip(rows) {
                    *slot = match format {
                        Format::Cohere => vector(row, width),
                        _ => google_vector(row, width),
                    };
                }
            }
        }
        Format::GoogleSingle => {
            if count != 1 {
                return Err(Error::Shape);
            }
            slots[0] = google_vector(response.embedding.ok_or(Error::Shape)?, width);
        }
    }
    let invalid = invalid || slots.iter().any(Option::is_none);
    Ok(Decoded {
        entries: slots
            .into_iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.map(|vector| (index, vector)))
            .collect(),
        usage,
        failure: invalid.then_some(Error::Shape),
    })
}
fn google_vector(raw: &RawValue, width: usize) -> Option<Vec<f32>> {
    vector(
        serde_json::from_str::<Values<'_>>(raw.get()).ok()?.values,
        width,
    )
}
/// A vector of exactly `width` finite `f32` values.
fn vector(raw: &RawValue, width: usize) -> Option<Vec<f32>> {
    let values: Vec<f64> = serde_json::from_str(raw.get()).ok()?;
    let values: Vec<f32> = values.into_iter().map(|v| v as f32).collect();
    (values.len() == width && values.iter().all(|v| v.is_finite())).then_some(values)
}

enum Inner {
    Remote(Box<RemoteEmbeddings>, Protocol),
    Local(Arc<LocalModel>),
}

/// The configured embedding provider of the `/v1/embeddings` route.
pub struct EmbeddingBackend {
    inner: Inner,
    protocol: String,
    model: String,
    source_identity: String,
    send_dimensions: bool,
    dimensions: usize,
    closed: CancellationToken,
}
impl EmbeddingBackend {
    pub fn remote(mut config: RemoteEmbeddings) -> Result<Self, Error> {
        let protocol = config.validate()?;
        let mut source_identity = config.endpoint.clone();
        if let Protocol::Google(family) = protocol {
            for part in [
                config.batch_endpoint.as_deref().unwrap_or(""),
                family.name(),
            ] {
                source_identity.push('\0');
                source_identity.push_str(part);
            }
        }
        Ok(Self {
            protocol: config.protocol.clone(),
            model: config.model.clone(),
            source_identity,
            send_dimensions: config.request_dimensions.is_some(),
            dimensions: config.dimensions,
            inner: Inner::Remote(Box::new(config), protocol),
            closed: CancellationToken::new(),
        })
    }
    /// A local GGUF embedding model; `identity` is its canonical manifest.
    pub fn local(model: Arc<LocalModel>, identity: &[u8]) -> Result<Self, Error> {
        let dimensions = model.dimensions().ok_or(Error::Invalid)?;
        Ok(Self {
            protocol: "gguf-embeddinggemma2".into(),
            model: model.name().to_owned(),
            source_identity: hex(&Sha256::digest(identity)),
            send_dimensions: false,
            dimensions,
            inner: Inner::Local(model),
            closed: CancellationToken::new(),
        })
    }
    pub fn dimensions(&self) -> usize {
        self.dimensions
    }
    pub fn protocol(&self) -> &str {
        &self.protocol
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    /// What distinguishes this provider in cache keys: its endpoints, or the local manifest digest.
    pub fn source_identity(&self) -> &str {
        &self.source_identity
    }
    pub fn send_dimensions(&self) -> bool {
        self.send_dimensions
    }
    /// The manifest digest of a local model.
    pub fn local_identity(&self) -> Option<&str> {
        matches!(self.inner, Inner::Local(_)).then_some(self.source_identity.as_str())
    }
    /// The backend a local model runs on while it is loaded.
    pub fn local_backend(&self) -> Option<crate::Backend> {
        match &self.inner {
            Inner::Local(model) => model.backend(),
            _ => None,
        }
    }
    pub fn closed(&self) -> bool {
        self.closed.is_cancelled()
    }
    /// Rejects new calls and ends calls in flight.
    pub fn stop(&self) {
        self.closed.cancel();
        if let Inner::Local(model) = &self.inner {
            model.stop();
        }
    }
    /// Stops, then waits until a local model has finished its running work and unloaded.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), Error> {
        self.stop();
        match &self.inner {
            Inner::Local(model) => model.shutdown(deadline).await,
            Inner::Remote(..) => Ok(()),
        }
    }

    /// Embeds `texts`, keeping every vector completed before a failure.
    pub async fn embed(&self, texts: Vec<String>, input: InputType, deadline: Instant) -> Outcome {
        if self.closed() {
            return Outcome::failed(Error::Closed);
        }
        let work = async {
            match &self.inner {
                Inner::Remote(remote, protocol) => {
                    remote.embed(*protocol, &texts, input, deadline).await
                }
                Inner::Local(model) => {
                    let mut outcome = Outcome {
                        tokens: vec![None; texts.len()],
                        ..Outcome::default()
                    };
                    for (index, text) in texts.into_iter().enumerate() {
                        match model.embed(text, input, deadline).await {
                            Ok((vector, tokens)) => {
                                outcome.tokens[index] = Some(tokens);
                                outcome.entries.push((index, vector));
                            }
                            Err(error) => {
                                outcome.failure = Some(error);
                                break;
                            }
                        }
                    }
                    outcome
                }
            }
        };
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Outcome::failed(Error::Closed),
            outcome = work => outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(body: &str, count: usize, format: Format) -> Result<Decoded, Error> {
        decode(body.as_bytes(), count, 2, format)
    }
    #[test]
    fn indexed_rows_keep_unique_valid_positions() {
        let result = run(
            r#"{"data":[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[3,4]},{"index":1,"embedding":[5,6]}]}"#,
            3,
            Format::Indexed,
        )
        .unwrap();
        assert_eq!(result.entries, vec![(0, vec![1., 2.])]);
        assert_eq!(result.failure, Some(Error::Shape));
        let result = run(
            r#"{"data":[{"index":1,"embedding":[1,2]}],"usage":{"total_tokens":7}}"#,
            2,
            Format::Indexed,
        )
        .unwrap();
        assert_eq!(result.entries, vec![(1, vec![1., 2.])]);
        assert_eq!(result.usage.unwrap().get(), r#"{"total_tokens":7}"#);
        assert!(
            run(
                r#"{"data":[{"index":0,"embedding":[1,2]}]"#,
                1,
                Format::Indexed
            )
            .is_err()
        );
        let complete = run(
            r#"{"data":[{"index":0,"embedding":[1,2]}]}"#,
            1,
            Format::Indexed,
        )
        .unwrap();
        assert!(complete.failure.is_none());
    }
    #[test]
    fn reported_tokens_are_shared_out_exactly_by_input_bytes() {
        assert_eq!(apportion(10, &[1, 1, 2]), [3, 2, 5]);
        assert_eq!(apportion(7, &[0, 0]), [4, 3]);
        assert_eq!(apportion(0, &[5, 5]), [0, 0]);
        assert_eq!(apportion(100, &[1, 99]).iter().sum::<u64>(), 100);
        let usage = |text: &str| RawValue::from_string(text.into()).unwrap();
        for (body, tokens) in [
            (r#"{"prompt_tokens":5,"total_tokens":5}"#, Some(5)),
            (r#"{"total_tokens":6}"#, Some(6)),
            (r#"{"input_tokens":7}"#, Some(7)),
            (r#"{"promptTokenCount":8}"#, Some(8)),
            (r#"{"other":1}"#, None),
            ("[1]", None),
        ] {
            assert_eq!(total_tokens(&usage(body)), tokens);
        }
    }
    #[test]
    fn positional_rows_need_the_exact_cardinality() {
        let cohere = run(
            r#"{"embeddings":{"float":[[1,2],[3],[4,5]]},"meta":{"billed_units":{"input_tokens":3}}}"#,
            3,
            Format::Cohere,
        )
        .unwrap();
        assert_eq!(cohere.entries, vec![(0, vec![1., 2.]), (2, vec![4., 5.])]);
        assert!(cohere.failure.is_some());
        assert_eq!(cohere.usage.unwrap().get(), r#"{"input_tokens":3}"#);
        let short = run(r#"{"embeddings":{"float":[[1,2]]}}"#, 2, Format::Cohere).unwrap();
        assert!(short.entries.is_empty());
        let google = run(
            r#"{"embeddings":[{"values":[1,2]},{"values":[1e39,0]}]}"#,
            2,
            Format::GoogleBatch,
        )
        .unwrap();
        assert_eq!(google.entries, vec![(0, vec![1., 2.])]);
        assert_eq!(google.failure, Some(Error::Shape));
        let single = run(r#"{"embedding":{"values":[1,2]}}"#, 1, Format::GoogleSingle).unwrap();
        assert!(single.failure.is_none());
        let exact = run(
            r#"{"embeddings":{"float":[[1,2],[3,4]]}}"#,
            2,
            Format::Cohere,
        )
        .unwrap();
        assert!(exact.failure.is_none());
    }
}
