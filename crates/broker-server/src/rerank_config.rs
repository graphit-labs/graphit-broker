//! The `services.rerank` configuration; secrets never enter the administrative view.
use super::embeddings_config::{
    Local, Upstream, declared_metadata, local_model, nz, remote_embeddings, remote_view, required,
};
use super::*;
use broker_models::{GraphitService, RemoteRerank, RerankBackend};
use broker_presence::RerankHttpConfig;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rerank {
    #[serde(default = "super::enabled")]
    pub(super) enabled: bool,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    max_documents: usize,
    #[serde(default)]
    max_document_bytes: usize,
    request_timeout: Option<Budget>,
    required_scopes: Option<Vec<String>>,
    request_body_bytes: Option<NonZeroUsize>,
    response_body_bytes: Option<NonZeroUsize>,
    identity_json_bytes: Option<NonZeroUsize>,
    grants_json_bytes: Option<NonZeroUsize>,
    max_batch: Option<NonZeroUsize>,
    dimensions: Option<NonZeroUsize>,
    cache: Option<Cache>,
    upstream: Option<Upstream>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    ttl: Budget,
    max_entries: usize,
}
pub(crate) struct PreparedRerank {
    pub http: RerankHttpConfig,
    pub backend: Arc<RerankBackend>,
    pub(super) view: serde_json::Value,
}
/// Rerank by cosine similarity over an embedding provider.
fn embedding(protocol: &str) -> bool {
    matches!(
        protocol,
        "openai"
            | "openai-compatible"
            | "openai-embeddings-v1"
            | "cohere-embed-v2"
            | "voyage-embeddings-v1"
            | "google"
            | "google-embed-content-v1beta"
            | "gemini"
            | "gemini-embed-content-v1beta"
    )
}
impl Rerank {
    pub(super) fn prepare(
        self,
        base: &Path,
        audience: &str,
    ) -> Result<PreparedRerank, ServerError> {
        let scopes = required(self.required_scopes)?;
        presence_scopes(&scopes, true)?;
        let docs = nz(if self.max_documents == 0 {
            1000
        } else {
            self.max_documents
        })?;
        let docbytes = nz(if self.max_document_bytes == 0 {
            1024 * 1024
        } else {
            self.max_document_bytes
        })?;
        let batch = required(self.max_batch)?;
        presence_sql_cap(batch)?;
        let request = required(self.request_body_bytes)?;
        let response = required(self.response_body_bytes)?;
        let identity = required(self.identity_json_bytes)?;
        let grants = required(self.grants_json_bytes)?;
        for cap in [request, response, identity, grants] {
            presence_sql_cap(cap)?;
        }
        let timeout = self
            .request_timeout
            .map(|v| v.0)
            .unwrap_or(Duration::from_secs(45));
        let (cache_ttl, cache_entries) = self
            .cache
            .map(|c| (c.ttl.0, c.max_entries))
            .unwrap_or((Duration::from_secs(300), 1000));
        let mut u = required(self.upstream)?;
        u.protocol = u.protocol.trim().to_ascii_lowercase();
        let graphit = u.protocol == "graphit-rerank-v1";
        if !graphit && (u.service_revision.is_some() || u.max_documents.is_some()) {
            return Err(ServerError::Configuration);
        }
        let cosine = embedding(&u.protocol);
        if !cosine && (self.dimensions.is_some() || u.send_dimensions) {
            return Err(ServerError::Configuration);
        }
        let local = u.protocol == "gguf-bge-reranker-v2-m3";
        u.check_kind(local)?;
        let (backend, revision, model, model_revision, recipe, mut view) = if local {
            if u.model.trim().is_empty() {
                return Err(ServerError::Configuration);
            }
            let Local {
                model,
                manifest,
                identity,
                recipe,
                view,
            } = local_model(u, base, false)?;
            let backend =
                RerankBackend::local(model, &identity).map_err(|_| ServerError::Configuration)?;
            let prefix = match self.revision.trim() {
                "" => manifest.id.as_str(),
                revision => revision,
            };
            let digest = backend.local_identity().ok_or(ServerError::Configuration)?;
            let revision = format!("{prefix}@sha256:{digest}");
            (
                backend,
                revision,
                manifest.id,
                manifest.revision,
                recipe,
                view,
            )
        } else {
            if self.revision.trim().is_empty() {
                return Err(ServerError::Configuration);
            }
            let mut view = remote_view(&u, base)?;
            let model = declared_metadata(u.model.clone())?;
            let model_revision = declared_metadata(required(u.model_revision.take())?)?;
            let recipe = declared_metadata(required(u.recipe.take())?)?;
            let backend = if cosine {
                let dimensions = required(self.dimensions)?.get();
                let remote =
                    remote_embeddings(u, base, dimensions, batch.get(), docs.get(), request.get())?;
                RerankBackend::embedding(remote).map_err(|_| ServerError::Configuration)?
            } else {
                let headers = u.api_key_headers()?;
                let endpoint = required(u.url)?;
                let client = required(u.transport)?.client(base, &endpoint, &headers)?;
                let remote = RemoteRerank {
                    client,
                    protocol: u.protocol,
                    endpoint,
                    model: model.clone(),
                    headers,
                    max_batch: batch.get(),
                    max_input_bytes: request.get(),
                };
                if graphit {
                    let service_revision = declared_metadata(required(u.service_revision)?)?;
                    let max_documents = required(u.max_documents)?;
                    presence_sql_cap(max_documents)?;
                    view["service_revision"] = serde_json::json!(service_revision);
                    view["max_documents"] = serde_json::json!(max_documents);
                    RerankBackend::graphit(
                        remote,
                        GraphitService {
                            model_revision: model_revision.clone(),
                            recipe: recipe.clone(),
                            service_revision,
                            max_documents: max_documents.get(),
                        },
                    )
                } else {
                    RerankBackend::remote(remote)
                }
                .map_err(|_| ServerError::Configuration)?
            };
            let model = if cosine {
                backend.model().to_owned()
            } else {
                model
            };
            (backend, self.revision, model, model_revision, recipe, view)
        };
        view["protocol"] = serde_json::json!(backend.protocol());
        if timeout.is_zero()
            || Instant::now().checked_add(cache_ttl).is_none()
            || axum::http::HeaderValue::from_str(&revision).is_err()
        {
            return Err(ServerError::Configuration);
        }
        let http = RerankHttpConfig {
            revision: revision.clone(),
            model: model.clone(),
            model_revision: model_revision.clone(),
            recipe: recipe.clone(),
            max_documents: docs,
            max_document_bytes: docbytes,
            request_body_bytes: request,
            response_body_bytes: response,
            request_timeout: timeout,
            local_audience: audience.to_owned(),
            required_scopes: scopes.clone(),
            cache_ttl,
            cache_entries,
        };
        let view = serde_json::json!({"enabled":true,"revision":revision,"model":model,"model_revision":model_revision,"recipe":recipe,"max_documents":docs,"max_document_bytes":docbytes,"max_batch":batch,"dimensions":self.dimensions,"request_timeout":admin_config_view::Time(timeout),"required_scopes":scopes,"request_body_bytes":request,"response_body_bytes":response,"identity_json_bytes":identity,"grants_json_bytes":grants,"cache":{"ttl":admin_config_view::Time(cache_ttl),"max_entries":cache_entries},"upstream":view});
        Ok(PreparedRerank {
            http,
            backend: Arc::new(backend),
            view,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn remote() -> Value {
        json!({
        "enabled":true,"revision":"rerank-route-v1","max_batch":2,"required_scopes":[],
        "request_body_bytes":8192,"response_body_bytes":8192,"identity_json_bytes":8192,"grants_json_bytes":16384,
        "upstream":{"protocol":"graphit-rerank-v1","service_revision":"upstream-service-v7","max_documents":8,"model":"fixture-reranker","model_revision":"fixture-r1","recipe":"native-rerank-v1","url":"http://127.0.0.1:19091/rerank","api_key":"private-config-canary",
        "transport":{"request_body_bytes":8192,"response_body_bytes":8192,"url_bytes":2048,"header_bytes":4096,"header_count":32,"max_in_flight":2,"max_idle_per_host":2,"idle_timeout":"30s","max_certificates":8,"max_certificate_bytes":65536,"allow_loopback_http":true}}
        })
    }
    fn parse(value: Value) -> Result<PreparedRerank, ServerError> {
        let config: Rerank =
            serde_json::from_value(value).map_err(|_| ServerError::Configuration)?;
        config.prepare(Path::new("."), "native-api")
    }
    #[tokio::test]
    async fn rerank_captured_defaults_redaction_protocols_and_explicit_bounds() {
        let prepared = parse(remote()).unwrap();
        assert_eq!(prepared.http.max_documents.get(), 1000);
        assert_eq!(prepared.http.max_document_bytes.get(), 1024 * 1024);
        assert_eq!(prepared.http.request_timeout, Duration::from_secs(45));
        assert_eq!(prepared.http.cache_ttl, Duration::from_secs(300));
        assert_eq!(prepared.http.cache_entries, 1000);
        assert_eq!(prepared.http.local_audience, "native-api");
        let view = serde_json::to_string(&prepared.view).unwrap();
        assert!(!view.contains("private-config-canary"));
        assert!(view.contains("[configured-secret]"));
        assert!(view.contains("allow_loopback_http"));
        prepared.backend.stop();
        let example = include_str!("../tests/fixtures/rerank.yaml");
        let example: Value = serde_saphyr::from_str(example).unwrap();
        let documented = parse(example["services"]["rerank"].clone()).unwrap();
        assert_eq!(documented.http.revision, "rerank-route-v1");
        assert_eq!(documented.http.max_documents.get(), 1000);
        documented.backend.stop();
        for protocol in [
            "cohere",
            "cohere-v2",
            "jina",
            "jina-v1",
            "voyage",
            "voyage-v1",
            "graphit-rerank-v1",
        ] {
            let mut v = remote();
            v["upstream"]["protocol"] = json!(protocol);
            if v["upstream"]["protocol"] != "graphit-rerank-v1" {
                let upstream = v["upstream"].as_object_mut().unwrap();
                upstream.remove("service_revision");
                upstream.remove("max_documents");
            }
            v["upstream"]["model"] = json!("fixture-model");
            let prepared = parse(v).unwrap_or_else(|_| panic!("protocol {protocol} rejected"));
            assert_eq!(prepared.backend.protocol(), protocol);
            prepared.backend.stop();
        }
        for protocol in [
            "openai",
            "openai-compatible",
            "openai-embeddings-v1",
            "cohere-embed-v2",
            "voyage-embeddings-v1",
            "google",
            "google-embed-content-v1beta",
            "gemini",
            "gemini-embed-content-v1beta",
        ] {
            let mut v = remote();
            v["upstream"]["protocol"] = json!(protocol);
            if v["upstream"]["protocol"] != "graphit-rerank-v1" {
                let upstream = v["upstream"].as_object_mut().unwrap();
                upstream.remove("service_revision");
                upstream.remove("max_documents");
            }
            v["upstream"]["model"] = json!("fixture-model");
            v["dimensions"] = json!(2);
            let prepared = parse(v).unwrap_or_else(|_| panic!("protocol {protocol} rejected"));
            assert_eq!(prepared.backend.protocol(), protocol);
            prepared.backend.stop();
        }
        for field in [
            "max_batch",
            "required_scopes",
            "request_body_bytes",
            "response_body_bytes",
            "identity_json_bytes",
            "grants_json_bytes",
            "upstream",
        ] {
            let mut v = remote();
            v.as_object_mut().unwrap().remove(field);
            assert!(
                matches!(parse(v), Err(ServerError::Configuration)),
                "{field}"
            );
        }
        for variant in 0..8 {
            let mut v = remote();
            match variant {
                0 => v["upstream"]["protocol"] = json!("unsupported"),
                1 => v["upstream"]["device"] = json!("cpu"),
                2 => v["upstream"]["api_key_header"] = json!("Content-Length"),
                3 => v["revision"] = json!(" "),
                4 => v["request_timeout"] = json!("0s"),
                5 => v["dimensions"] = json!(2),
                6 => v["upstream"]["protocol"] = json!("openai"),
                _ => v["upstream"]["send_dimensions"] = json!(true),
            };
            assert!(
                matches!(parse(v), Err(ServerError::Configuration)),
                "variant {variant}"
            );
        }
        let mut v = remote();
        v["upstream"]["model"] = json!("");
        assert!(matches!(parse(v), Err(ServerError::Configuration)));
        let mut v = remote();
        v["model"] = json!("caller-selection");
        assert!(matches!(parse(v), Err(ServerError::Configuration)));
        let mut v = remote();
        v["upstream"] = json!({"protocol":"gguf-bge-reranker-v2-m3","model":"bge-reranker-v2-m3"});
        assert!(matches!(parse(v), Err(ServerError::Configuration)));
        let services: embeddings_config::Services =
            serde_json::from_value(json!({"rerank":{"enabled":false}})).unwrap();
        let (a, b) = services.prepare_all(Path::new("."), "native-api").unwrap();
        assert!(a.is_none() && b.is_none());
    }

    #[tokio::test]
    async fn graphit_upstream_descriptor_is_explicit_and_separate_from_outer_service() {
        for field in ["service_revision", "max_documents"] {
            let mut document = remote();
            document["upstream"].as_object_mut().unwrap().remove(field);
            assert!(
                matches!(parse(document), Err(ServerError::Configuration)),
                "{field}"
            );
        }
        for value in [json!(""), json!(" padded "), json!("invalid\nvalue")] {
            let mut document = remote();
            document["upstream"]["service_revision"] = value;
            assert!(matches!(parse(document), Err(ServerError::Configuration)));
        }
        let mut document = remote();
        document["upstream"]["max_documents"] = json!(0);
        assert!(matches!(parse(document), Err(ServerError::Configuration)));
        let mut document = remote();
        document["upstream"]["protocol"] = json!("cohere");
        assert!(matches!(parse(document), Err(ServerError::Configuration)));
        let prepared = parse(remote()).unwrap();
        assert_eq!(prepared.http.revision, "rerank-route-v1");
        assert_eq!(prepared.http.max_documents.get(), 1000);
        assert_eq!(
            prepared.view["upstream"]["service_revision"],
            "upstream-service-v7"
        );
        assert_eq!(prepared.view["upstream"]["max_documents"], 8);
        prepared.backend.stop();
    }

    #[tokio::test]
    async fn rerank_google_prefix_budget_covers_all_documents_before_chunks() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1beta", listener.local_addr().unwrap());
        let router = Router::new()
            .route(
                "/v1beta/models/gemini-embedding-2-preview:embedContent",
                post(
                    |State(calls): State<Arc<AtomicUsize>>, Json(body): Json<Value>| async move {
                        let index = calls.fetch_add(1, Ordering::SeqCst);
                        assert!(body.to_string().contains(if index == 0 {
                            "task: search result | query: "
                        } else {
                            "title: none | text: "
                        }));
                        Json(json!({"embedding":{"values":[1.0,0.0]}}))
                    },
                ),
            )
            .with_state(calls.clone());
        let (signal, stopped) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let mut value = remote();
        value["max_documents"] = json!(8);
        value["max_batch"] = json!(1);
        value["request_body_bytes"] = json!(256);
        value["dimensions"] = json!(2);
        value["upstream"]["protocol"] = json!("gemini");
        let upstream = value["upstream"].as_object_mut().unwrap();
        upstream.remove("service_revision");
        upstream.remove("max_documents");
        value["upstream"]["model"] = json!("gemini-embedding-2-preview");
        value["upstream"]["url"] = json!(endpoint);
        let prepared = parse(value).unwrap();
        let documents = vec!["a".repeat(24); 8];
        assert!(
            serde_json::to_vec(&json!({"query":"q","documents":documents}))
                .unwrap()
                .len()
                <= 256
        );
        let results = prepared
            .backend
            .rerank(
                "q".into(),
                documents,
                8,
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 8);
        assert_eq!(calls.load(Ordering::SeqCst), 9);
        assert!(results.iter().all(|r| r.relevance_score == 1.0));
        prepared.backend.stop();
        signal.send(()).unwrap();
        job.await.unwrap();
    }
    #[tokio::test]
    async fn remote_model_provenance_is_required_and_cannot_be_normalized_or_invented() {
        for field in ["model_revision", "recipe"] {
            for value in [
                serde_json::Value::Null,
                serde_json::json!(""),
                serde_json::json!(" padded "),
                serde_json::json!("invalid\nvalue"),
            ] {
                let mut document = remote();
                document["upstream"][field] = value;
                assert!(matches!(parse(document), Err(ServerError::Configuration)));
            }
        }
        let prepared = parse(remote()).unwrap();
        assert_ne!(prepared.http.revision, prepared.http.model_revision);
        assert!(!prepared.http.model.is_empty());
        assert!(!prepared.http.recipe.is_empty());
        prepared.backend.stop();
    }
}
