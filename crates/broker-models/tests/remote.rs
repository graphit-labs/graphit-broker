//! Remote rerank and embedding providers against a loopback HTTP peer.
#[path = "support/model_http.rs"]
mod wire;

use broker_models::{
    EmbeddingBackend, Error, GoogleFamily, GraphitService, HttpClient, HttpOptions, InputType,
    RemoteEmbeddings, RemoteRerank, RerankBackend,
};
use http::HeaderMap;
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use wire::{fixture, reply};

fn client() -> HttpClient {
    HttpClient::new(HttpOptions {
        request_body_bytes: 10000,
        response_body_bytes: 10000,
        max_in_flight: 1,
        allow_loopback_http: true,
        ..HttpOptions::default()
    })
    .unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn service() -> GraphitService {
    GraphitService {
        model_revision: "fixture-r1".into(),
        recipe: "native-rerank-v1".into(),
        service_revision: "upstream-service-v7".into(),
        max_documents: 2,
    }
}
fn remote(origin: &str, protocol: &str) -> RemoteRerank {
    RemoteRerank {
        client: client(),
        protocol: protocol.into(),
        endpoint: origin.into(),
        model: "fixture-model".into(),
        headers: HeaderMap::new(),
        max_batch: 2,
        max_input_bytes: 10000,
    }
}
fn native(origin: &str, protocol: &str) -> RerankBackend {
    if protocol == "graphit-rerank-v1" {
        return RerankBackend::graphit(remote(origin, protocol), service()).unwrap();
    }
    RerankBackend::remote(remote(origin, protocol)).unwrap()
}
fn embeddings(origin: &str, protocol: &str) -> RemoteEmbeddings {
    let google = matches!(protocol, "google" | "gemini");
    RemoteEmbeddings {
        client: client(),
        protocol: protocol.into(),
        endpoint: if google {
            format!("{origin}/v1beta/models/fixture-model:embedContent")
        } else {
            origin.into()
        },
        batch_endpoint: google
            .then(|| format!("{origin}/v1beta/models/fixture-model:batchEmbedContents")),
        model: if google {
            "models/fixture-model".into()
        } else {
            "fixture-model".into()
        },
        dimensions: 2,
        request_dimensions: None,
        google_family: google.then_some(GoogleFamily::Gemini2),
        headers: HeaderMap::new(),
        max_batch: 2,
        max_input_bytes: 10000,
    }
}
fn docs() -> Vec<String> {
    vec!["a".into(), "b".into(), "c".into()]
}
const IDENTITY: &str = r#"{"revision":"upstream-service-v7","model":"fixture-model","model_revision":"fixture-r1","recipe":"native-rerank-v1"}"#;

#[tokio::test]
async fn remote_families_batch_then_rank_global_top_n_and_ties() {
    for protocol in [
        "cohere",
        "cohere-v2",
        "voyage",
        "voyage-v1",
        "jina",
        "jina-v1",
        "graphit-rerank-v1",
    ] {
        let envelope = if protocol.starts_with("voyage") {
            "data"
        } else {
            "results"
        };
        let mut first =
            json!({envelope:[{"index":1,"relevance_score":0.4},{"index":0,"relevance_score":0.4}]});
        let mut second = json!({envelope:[{"index":0,"relevance_score":0.9}]});
        if protocol == "graphit-rerank-v1" {
            for response in [&mut first, &mut second] {
                response["graphit"] = serde_json::from_str(IDENTITY).unwrap();
            }
        }
        let tcp = fixture(vec![reply(first), reply(second)]).await;
        let backend = native(&tcp.origin, protocol);
        let result = backend
            .rerank("query".into(), docs(), 2, deadline())
            .await
            .unwrap();
        assert_eq!(result.iter().map(|r| r.index).collect::<Vec<_>>(), [2, 0]);
        assert_eq!(
            result.iter().map(|r| r.relevance_score).collect::<Vec<_>>(),
            [0.9, 0.4]
        );
        assert_eq!(backend.protocol(), protocol);
        assert_eq!(backend.effective_identity().len(), 64);
        assert!(backend.local_identity().is_none());
        let requests = tcp.server.await.unwrap();
        assert_eq!(requests.len(), 2);
        let graphit = protocol == "graphit-rerank-v1";
        assert!(
            requests
                .iter()
                .all(|r| r.body.get("model").is_none() == graphit)
        );
        assert!(
            requests
                .iter()
                .all(|r| !r.head.to_ascii_lowercase().contains("authorization:"))
        );
        if protocol.starts_with("voyage") {
            assert_eq!(requests[0].body["top_k"], 2);
            assert_eq!(requests[0].body["return_documents"], false);
        }
    }
}

#[tokio::test]
async fn graphit_identity_must_match_each_field_and_bounds_batches() {
    for field in ["revision", "model", "model_revision", "recipe"] {
        let mut body = json!({"results":[{"index":0,"relevance_score":0.8}]});
        body["graphit"] = serde_json::from_str(IDENTITY).unwrap();
        body["graphit"][field] = json!("different-upstream");
        let tcp = fixture(vec![reply(body)]).await;
        let backend = native(&tcp.origin, "graphit-rerank-v1");
        let result = backend
            .rerank("query".into(), vec!["a".into()], 1, deadline())
            .await;
        assert_eq!(result, Err(Error::Shape), "{field}");
        assert_eq!(tcp.server.await.unwrap().len(), 1);
    }
    let mut body = json!({"results":[{"index":0,"relevance_score":0.8}]});
    body["graphit"] = serde_json::from_str(IDENTITY).unwrap();
    let tcp = fixture(vec![reply(body.clone()), reply(body)]).await;
    let one = GraphitService {
        max_documents: 1,
        ..service()
    };
    let backend =
        RerankBackend::graphit(remote(&tcp.origin, "graphit-rerank-v1"), one.clone()).unwrap();
    let original = backend.effective_identity().to_owned();
    for variant in 0..4 {
        let mut changed = one.clone();
        match variant {
            0 => changed.model_revision.push('2'),
            1 => changed.recipe.push('2'),
            2 => changed.service_revision.push('2'),
            _ => changed.max_documents = 2,
        }
        let changed =
            RerankBackend::graphit(remote(&tcp.origin, "graphit-rerank-v1"), changed).unwrap();
        assert_ne!(changed.effective_identity(), original);
    }
    let result = backend
        .rerank("query".into(), vec!["a".into(), "b".into()], 2, deadline())
        .await
        .unwrap();
    assert_eq!(result.len(), 2);
    let requests = tcp.server.await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| r.body["documents"].as_array().unwrap().len() == 1)
    );
}

#[tokio::test]
async fn embedding_families_use_query_and_document_modes_and_cosine() {
    for protocol in [
        "openai",
        "openai-compatible",
        "openai-embeddings-v1",
        "cohere-embed-v2",
        "voyage-embeddings-v1",
        "google",
        "gemini",
    ] {
        let (q, d) = match protocol {
            "cohere-embed-v2" => (
                json!({"embeddings":{"float":[[1.0,0.0]]}}),
                json!({"embeddings":{"float":[[1.0,0.0],[0.0,1.0]]}}),
            ),
            "google" | "gemini" => (
                json!({"embedding":{"values":[1.0,0.0]}}),
                json!({"embeddings":[{"values":[1.0,0.0]},{"values":[0.0,1.0]}]}),
            ),
            _ => (
                json!({"data":[{"index":0,"embedding":[1.0,0.0]}]}),
                json!({"data":[{"index":1,"embedding":[0.0,1.0]},{"index":0,"embedding":[1.0,0.0]}]}),
            ),
        };
        let tcp = fixture(vec![reply(q), reply(d)]).await;
        let backend = RerankBackend::embedding(embeddings(&tcp.origin, protocol)).unwrap();
        let result = backend
            .rerank("query".into(), vec!["a".into(), "b".into()], 2, deadline())
            .await
            .unwrap();
        assert_eq!(result.iter().map(|r| r.index).collect::<Vec<_>>(), [0, 1]);
        assert_eq!(
            result.iter().map(|r| r.relevance_score).collect::<Vec<_>>(),
            [1.0, 0.0]
        );
        let requests = tcp.server.await.unwrap();
        assert_eq!(requests.len(), 2);
        match protocol {
            "cohere-embed-v2" => {
                assert_eq!(requests[0].body["input_type"], "search_query");
                assert_eq!(requests[1].body["input_type"], "search_document");
            }
            "voyage-embeddings-v1" => {
                assert_eq!(requests[0].body["input_type"], "query");
                assert_eq!(requests[1].body["input_type"], "document");
            }
            "google" | "gemini" => {
                let text = &requests[0].body["content"]["parts"][0]["text"];
                assert_eq!(text, "task: search result | query: query");
                assert!(requests[1].head.contains(":batchEmbedContents"));
            }
            _ => assert_eq!(requests[0].body["encoding_format"], "float"),
        }
    }
}

#[tokio::test]
async fn a_failed_document_batch_yields_no_partial_ranking() {
    let tcp = fixture(vec![
        reply(json!({"data":[{"index":0,"embedding":[1.0,0.0]}]})),
        reply(
            json!({"data":[{"index":0,"embedding":[1.0,0.0]},{"index":0,"embedding":[0.0,1.0]}]}),
        ),
    ])
    .await;
    let backend = RerankBackend::embedding(embeddings(&tcp.origin, "openai")).unwrap();
    let error = backend
        .rerank("query".into(), vec!["a".into(), "b".into()], 1, deadline())
        .await
        .unwrap_err();
    assert_eq!(error, Error::Shape);
    assert!(!error.temporal());
    assert_eq!(tcp.server.await.unwrap().len(), 2);
}

#[tokio::test]
async fn embeddings_keep_completed_batches_and_usage_after_a_later_failure() {
    let tcp = fixture(vec![
        reply(json!({"data":[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[3,4]}],"usage":{"tokens":2}})),
        reply(json!({"data":[{"index":0,"embedding":[5]}]})),
    ])
    .await;
    let backend = EmbeddingBackend::remote(embeddings(&tcp.origin, "openai")).unwrap();
    let texts = vec!["a".into(), "b".into(), "c".into()];
    let outcome = backend.embed(texts, InputType::Document, deadline()).await;
    assert_eq!(
        outcome.entries,
        vec![(0, vec![1.0, 2.0]), (1, vec![3.0, 4.0])]
    );
    assert_eq!(outcome.usage.len(), 1);
    assert_eq!(outcome.failure, Some(Error::Shape));
    assert_eq!(tcp.server.await.unwrap().len(), 2);
}

#[tokio::test]
async fn stop_ends_a_call_in_flight_and_later_calls_are_closed() {
    let mut response = reply(json!({"results":[{"index":0,"relevance_score":1.0}]}));
    response.delay = Duration::from_millis(200);
    let tcp = fixture(vec![response]).await;
    let backend = Arc::new(native(&tcp.origin, "cohere"));
    let running = {
        let backend = backend.clone();
        tokio::spawn(async move {
            backend
                .rerank("query".into(), vec!["a".into()], 1, deadline())
                .await
        })
    };
    tcp.observed.notified().await;
    backend.stop();
    assert_eq!(running.await.unwrap(), Err(Error::Closed));
    assert!(backend.closed());
    assert_eq!(
        backend
            .rerank("query".into(), vec!["a".into()], 1, deadline())
            .await,
        Err(Error::Closed)
    );
    assert_eq!(tcp.server.await.unwrap().len(), 1);
}

#[tokio::test]
async fn limits_and_an_expired_deadline_fail_before_any_request() {
    let tcp = fixture(vec![]).await;
    let backend = native(&tcp.origin, "cohere");
    assert_eq!(
        backend
            .rerank("query".into(), docs(), 2, Instant::now())
            .await,
        Err(Error::Deadline)
    );
    assert_eq!(
        backend.rerank("query".into(), docs(), 4, deadline()).await,
        Err(Error::Invalid)
    );
    let mut small = remote(&tcp.origin, "cohere");
    small.max_input_bytes = 4;
    let small = RerankBackend::remote(small).unwrap();
    assert_eq!(
        small.rerank("query".into(), docs(), 1, deadline()).await,
        Err(Error::Limit)
    );
    let mut bad = remote(&tcp.origin, "cohere");
    bad.endpoint = "http://example.test/rerank".into();
    assert!(RerankBackend::remote(bad).is_err());
    assert!(tcp.server.await.unwrap().is_empty());
}
