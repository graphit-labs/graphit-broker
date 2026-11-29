//! Rerank providers: Cohere, Voyage, Jina and Graphit rerank APIs, cosine similarity over an
//! embedding provider, or a local GGUF cross-encoder.
use crate::{
    Error, HttpClient, InputType, LocalModel, RemoteEmbeddings, bounded, embed::Protocol, hex,
};
use http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, sync::Arc, time::Instant};
use tokio_util::sync::CancellationToken;

/// One ranked document: its input position and score.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RerankResult {
    pub index: usize,
    pub relevance_score: f64,
}

/// A remote rerank API.
pub struct RemoteRerank {
    pub client: HttpClient,
    /// `cohere`, `voyage` or `jina` (with an optional `-v1`/`-v2` suffix).
    pub protocol: String,
    pub endpoint: String,
    pub model: String,
    /// Authentication headers; the content type is set by the protocol.
    pub headers: HeaderMap,
    /// Documents per provider request.
    pub max_batch: usize,
    /// Total query and document bytes of one call.
    pub max_input_bytes: usize,
}
impl RemoteRerank {
    fn validate(&mut self) -> Result<(), Error> {
        self.protocol = self.protocol.trim().to_ascii_lowercase();
        if self.endpoint.trim().is_empty()
            || self.model.trim().is_empty()
            || self.max_batch == 0
            || self.max_input_bytes == 0
            || self.headers.contains_key(header::CONTENT_TYPE)
        {
            return Err(Error::Invalid);
        }
        self.client.check_endpoint(&self.endpoint)
    }
}

/// Another Graphit Broker's `/v1/rerank`, whose answers must carry this exact identity.
#[derive(Clone, Debug)]
pub struct GraphitService {
    pub model_revision: String,
    pub recipe: String,
    pub service_revision: String,
    pub max_documents: usize,
}

#[derive(Clone, Copy)]
enum Api {
    Cohere,
    Voyage,
    Jina,
}

enum Inner {
    Remote(Box<RemoteRerank>, Api),
    Graphit(Box<RemoteRerank>, GraphitService),
    Embedding(Box<RemoteEmbeddings>, Protocol),
    Local(Arc<LocalModel>),
}

/// The configured provider of the `/v1/rerank` route.
pub struct RerankBackend {
    inner: Inner,
    protocol: String,
    model: String,
    identity: String,
    closed: CancellationToken,
}

fn identity(parts: &[&[u8]]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part);
    }
    hex(&digest.finalize())
}

impl RerankBackend {
    fn new(inner: Inner, protocol: String, model: String, identity: String) -> Self {
        Self {
            inner,
            protocol,
            model,
            identity,
            closed: CancellationToken::new(),
        }
    }
    pub fn remote(mut config: RemoteRerank) -> Result<Self, Error> {
        config.validate()?;
        let api = match config.protocol.as_str() {
            "cohere" | "cohere-v2" => Api::Cohere,
            "voyage" | "voyage-v1" => Api::Voyage,
            "jina" | "jina-v1" => Api::Jina,
            _ => return Err(Error::Invalid),
        };
        let id = identity(&[
            config.protocol.as_bytes(),
            config.endpoint.as_bytes(),
            config.model.as_bytes(),
        ]);
        let (protocol, model) = (config.protocol.clone(), config.model.clone());
        Ok(Self::new(
            Inner::Remote(Box::new(config), api),
            protocol,
            model,
            id,
        ))
    }
    pub fn graphit(mut config: RemoteRerank, service: GraphitService) -> Result<Self, Error> {
        config.validate()?;
        if service.max_documents == 0 {
            return Err(Error::Invalid);
        }
        let id = identity(&[
            b"graphit-rerank-v1",
            config.endpoint.as_bytes(),
            config.model.as_bytes(),
            service.model_revision.as_bytes(),
            service.recipe.as_bytes(),
            service.service_revision.as_bytes(),
            &service.max_documents.to_le_bytes(),
        ]);
        let model = config.model.clone();
        Ok(Self::new(
            Inner::Graphit(Box::new(config), service),
            "graphit-rerank-v1".into(),
            model,
            id,
        ))
    }
    /// Cosine similarity between the query and document embeddings of `config`.
    pub fn embedding(mut config: RemoteEmbeddings) -> Result<Self, Error> {
        let protocol = config.validate()?;
        let family = match protocol {
            Protocol::Google(family) => family.name(),
            _ => "",
        };
        let request_dimensions = config
            .request_dimensions
            .map(|n| n.to_string())
            .unwrap_or_default();
        let id = identity(&[
            config.protocol.as_bytes(),
            config.endpoint.as_bytes(),
            config.model.as_bytes(),
            config.batch_endpoint.as_deref().unwrap_or("").as_bytes(),
            family.as_bytes(),
            &config.dimensions.to_le_bytes(),
            request_dimensions.as_bytes(),
        ]);
        let (name, model) = (config.protocol.clone(), config.model.clone());
        Ok(Self::new(
            Inner::Embedding(Box::new(config), protocol),
            name,
            model,
            id,
        ))
    }
    /// A local GGUF reranker; `identity` is its canonical manifest.
    pub fn local(model: Arc<LocalModel>, identity: &[u8]) -> Result<Self, Error> {
        if model.dimensions().is_some() {
            return Err(Error::Invalid);
        }
        let name = model.name().to_owned();
        Ok(Self::new(
            Inner::Local(model),
            "gguf-bge-reranker-v2-m3".into(),
            name,
            hex(&Sha256::digest(identity)),
        ))
    }
    pub fn protocol(&self) -> &str {
        &self.protocol
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    /// What distinguishes this provider in cache keys.
    pub fn effective_identity(&self) -> &str {
        &self.identity
    }
    /// The manifest digest of a local model.
    pub fn local_identity(&self) -> Option<&str> {
        matches!(self.inner, Inner::Local(_)).then_some(self.identity.as_str())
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
            _ => Ok(()),
        }
    }

    /// The `top_n` best documents, by descending score and then input position.
    pub async fn rerank(
        &self,
        query: String,
        documents: Vec<String>,
        top_n: usize,
        deadline: Instant,
    ) -> Result<Vec<RerankResult>, Error> {
        if self.closed() {
            return Err(Error::Closed);
        }
        if top_n == 0 || top_n > documents.len() {
            return Err(Error::Invalid);
        }
        let work = self.scores(query, documents, deadline);
        let scores = tokio::select! {
            biased;
            _ = self.closed.cancelled() => return Err(Error::Closed),
            scores = work => scores?,
        };
        Ok(rank(&scores, top_n))
    }

    async fn scores(
        &self,
        query: String,
        documents: Vec<String>,
        deadline: Instant,
    ) -> Result<Vec<f64>, Error> {
        match &self.inner {
            Inner::Remote(config, api) => {
                let chunk = match api {
                    Api::Voyage => config.max_batch.min(1000),
                    _ => config.max_batch,
                };
                remote_scores(
                    config,
                    Some(*api),
                    None,
                    &query,
                    &documents,
                    chunk,
                    deadline,
                )
                .await
            }
            Inner::Graphit(config, service) => {
                let chunk = config.max_batch.min(service.max_documents);
                remote_scores(
                    config,
                    None,
                    Some(service),
                    &query,
                    &documents,
                    chunk,
                    deadline,
                )
                .await
            }
            Inner::Embedding(config, protocol) => {
                let query =
                    embed_all(config, *protocol, vec![query], InputType::Query, deadline).await?;
                let documents =
                    embed_all(config, *protocol, documents, InputType::Document, deadline).await?;
                cosine(&query[0], &documents)
            }
            Inner::Local(model) => model.score(query, documents, deadline).await,
        }
    }
}

/// Every vector of `texts`, or the first failure.
async fn embed_all(
    config: &RemoteEmbeddings,
    protocol: Protocol,
    texts: Vec<String>,
    input: InputType,
    deadline: Instant,
) -> Result<Vec<Vec<f32>>, Error> {
    let outcome = config.embed(protocol, &texts, input, deadline).await;
    if let Some(error) = outcome.failure {
        return Err(error);
    }
    if outcome.entries.len() != texts.len() {
        return Err(Error::Shape);
    }
    Ok(outcome.entries.into_iter().map(|(_, v)| v).collect())
}

/// Cosine similarity of each document to the query, in `f64`.
fn cosine(query: &[f32], documents: &[Vec<f32>]) -> Result<Vec<f64>, Error> {
    let norm = |v: &[f32]| v.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>().sqrt();
    let query_norm = norm(query);
    if query_norm == 0.0 {
        return Err(Error::Shape);
    }
    documents
        .iter()
        .map(|document| {
            let document_norm = norm(document);
            if document.len() != query.len() || document_norm == 0.0 {
                return Err(Error::Shape);
            }
            let dot: f64 = query
                .iter()
                .zip(document)
                .map(|(&a, &b)| f64::from(a) * f64::from(b))
                .sum();
            let score = dot / (query_norm * document_norm);
            score.is_finite().then_some(score).ok_or(Error::Shape)
        })
        .collect()
}

/// Positions ordered by descending score, then ascending position; signed zeros tie.
pub(crate) fn rank(scores: &[f64], top_n: usize) -> Vec<RerankResult> {
    let mut order: Vec<usize> = (0..scores.len()).collect();
    order.sort_by(|&a, &b| {
        scores[b]
            .partial_cmp(&scores[a])
            .unwrap_or(Ordering::Equal)
            .then(a.cmp(&b))
    });
    order
        .into_iter()
        .take(top_n)
        .map(|index| RerankResult {
            index,
            relevance_score: scores[index],
        })
        .collect()
}

#[derive(Serialize)]
struct Request<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    query: &'a str,
    documents: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    top_n: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_k: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    return_documents: Option<bool>,
}
#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    results: Option<&'a RawValue>,
    #[serde(borrow)]
    data: Option<&'a RawValue>,
    graphit: Option<Identity>,
}
#[derive(Deserialize)]
struct Identity {
    revision: String,
    model: String,
    model_revision: String,
    recipe: String,
}
#[derive(Deserialize)]
struct Row {
    index: usize,
    relevance_score: f64,
}

/// Scores of every document, in input order, from batched provider calls.
#[allow(clippy::too_many_arguments)]
async fn remote_scores(
    config: &RemoteRerank,
    api: Option<Api>,
    graphit: Option<&GraphitService>,
    query: &str,
    documents: &[String],
    chunk: usize,
    deadline: Instant,
) -> Result<Vec<f64>, Error> {
    let total = query.len() + documents.iter().map(String::len).sum::<usize>();
    if total > config.max_input_bytes {
        return Err(Error::Limit);
    }
    let mut bodies = Vec::new();
    for batch in documents.chunks(chunk) {
        let count = batch.len();
        let request = Request {
            model: api.map(|_| config.model.as_str()),
            query,
            documents: batch,
            top_n: (!matches!(api, Some(Api::Voyage))).then_some(count),
            top_k: matches!(api, Some(Api::Voyage)).then_some(count),
            return_documents: matches!(api, Some(Api::Voyage | Api::Jina)).then_some(false),
        };
        let body = serde_json::to_vec(&request).map_err(|_| Error::Invalid)?;
        if body.len() > config.client.request_body_bytes() {
            return Err(Error::Limit);
        }
        bodies.push((count, body));
    }
    let mut scores = Vec::with_capacity(documents.len());
    for (count, body) in bodies {
        let bytes = bounded(
            deadline,
            config
                .client
                .post_json(&config.endpoint, &config.headers, body),
        )
        .await?;
        let response: Response<'_> = serde_json::from_slice(&bytes).map_err(|_| Error::Shape)?;
        if let Some(service) = graphit {
            let id = response.graphit.as_ref().ok_or(Error::Shape)?;
            if id.revision != service.service_revision
                || id.model != config.model
                || id.model_revision != service.model_revision
                || id.recipe != service.recipe
            {
                return Err(Error::Shape);
            }
        }
        let rows = match api {
            Some(Api::Voyage) => response.data,
            _ => response.results,
        };
        let rows: Vec<Row> =
            serde_json::from_str(rows.ok_or(Error::Shape)?.get()).map_err(|_| Error::Shape)?;
        scores.extend(ordered(rows, count)?);
    }
    Ok(scores)
}

/// Exactly one finite score per position of a batch of `count` documents.
fn ordered(rows: Vec<Row>, count: usize) -> Result<Vec<f64>, Error> {
    if rows.len() != count {
        return Err(Error::Shape);
    }
    let mut slots = vec![None; count];
    for row in rows {
        if row.index >= count
            || !row.relevance_score.is_finite()
            || slots[row.index].replace(row.relevance_score).is_some()
        {
            return Err(Error::Shape);
        }
    }
    slots.into_iter().map(|s| s.ok_or(Error::Shape)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranking_orders_by_score_then_position() {
        let ranked = rank(&[0.4, 0.4, 0.9, -0.0, 0.0], 5);
        let order: Vec<usize> = ranked.iter().map(|r| r.index).collect();
        assert_eq!(order, [2, 0, 1, 3, 4]);
        assert_eq!(rank(&[0.1, 0.2], 1)[0].index, 1);
    }
    #[test]
    fn cosine_rejects_zero_norms_and_width_mismatches() {
        let scores = cosine(&[1.0, 0.0], &[vec![1.0, 0.0], vec![0.0, 2.0]]).unwrap();
        assert_eq!(scores, [1.0, 0.0]);
        assert_eq!(cosine(&[0.0, 0.0], &[vec![1.0, 0.0]]), Err(Error::Shape));
        assert_eq!(cosine(&[1.0, 0.0], &[vec![1.0]]), Err(Error::Shape));
    }
    #[test]
    fn provider_rows_need_one_finite_score_per_position() {
        let row = |index, relevance_score| Row {
            index,
            relevance_score,
        };
        assert_eq!(
            ordered(vec![row(1, 0.5), row(0, 0.25)], 2).unwrap(),
            [0.25, 0.5]
        );
        assert!(ordered(vec![row(0, 0.5), row(0, 0.25)], 2).is_err());
        assert!(ordered(vec![row(0, f64::NAN)], 1).is_err());
        assert!(ordered(vec![row(2, 0.5), row(0, 0.25)], 2).is_err());
        assert!(ordered(vec![row(0, 0.5)], 2).is_err());
    }
}
