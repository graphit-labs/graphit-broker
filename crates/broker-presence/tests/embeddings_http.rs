#[path = "support/sqlite_admin_ingress_fixture.rs"]
#[allow(
    dead_code,
    unused_imports,
    reason = "shared genuine JWT and HTTPS F1 fixtures serve several protocol consumers"
)]
mod ingress;
#[path = "support/sqlite_admin_fixture.rs"]
#[allow(
    dead_code,
    reason = "shared persisted human/service fixtures also serve administration tests"
)]
mod opaque;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue},
    response::Response,
    routing::post,
};
use broker_control::{
    BrokerAccessIssuer, BrokerAccessTokenInput, BrokerAccessVerifier, Control, EmbeddingCache,
    EmbeddingCacheSettings,
};
use broker_models::{EmbeddingBackend, GoogleFamily, HttpClient, HttpOptions, RemoteEmbeddings};
use broker_presence::{EmbeddingsHttpConfig, disabled_embeddings_router, embeddings_router};
use broker_test_support::oidc as transport;
use opaque::{Fixture, n};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use transport::{Reply, Server};

const PATH: &str = "/v1/embeddings";
fn config() -> EmbeddingsHttpConfig {
    EmbeddingsHttpConfig {
        model: "fixture-model".into(),
        model_revision: "fixture-model-r1".into(),
        recipe: "retrieval-v1".into(),
        dimensions: n(2),
        max_batch: n(8),
        max_input_bytes: n(64),
        max_input_tokens: n(512),
        request_body_bytes: n(4096),
        response_body_bytes: n(16384),
        request_timeout: Duration::from_secs(2),
        local_audience: "admin-api".into(),
        required_scopes: vec![],
        cache: EmbeddingCacheSettings::default(),
    }
}
/// The embeddings route over a fresh cache handle on the fixture database.
fn embeddings(
    control: Arc<Control>,
    http: EmbeddingsHttpConfig,
    backend: Arc<EmbeddingBackend>,
) -> Result<Router, broker_control::Error> {
    let cache = Arc::new(EmbeddingCache::new(&control, http.cache).unwrap());
    embeddings_router(control, http, backend, cache)
}
fn grants(f: &Fixture, kind: &str, principal: &str) {
    let db = f.db();
    db.execute_batch("DELETE FROM grant_capabilities;DELETE FROM grant_projects;DELETE FROM grant_s3_operations;DELETE FROM grant_s3_prefixes;DELETE FROM resource_grants;").unwrap();
    db.execute("INSERT INTO resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at)VALUES('embedding-fixture','fixture',?1,?2,'',0,0)",rusqlite::params![kind,principal]).unwrap();
    db.execute(
        "INSERT INTO grant_capabilities(grant_id,value)VALUES('embedding-fixture','embedding*')",
        [],
    )
    .unwrap();
    // A PROJECT selector must not restrict this capability-only endpoint.
    db.execute("INSERT INTO grant_projects(grant_id,value)VALUES('embedding-fixture','01KSH1CRFFG8Z74B5ZS78WW808')",[]).unwrap();
    db.execute("INSERT INTO resource_acl_state(id,revision,updated_at)VALUES(1,1,0) ON CONFLICT(id) DO UPDATE SET revision=revision+1",[]).unwrap();
}
struct PeerState {
    family: &'static str,
    /// Each text gets its own vector (OpenAI shape only): `[bytes, sum of bytes]`.
    distinct: AtomicBool,
    partial: AtomicBool,
    width: AtomicUsize,
    delay_ms: AtomicU64,
    delay_after: AtomicUsize,
    seen: Mutex<Vec<(HeaderMap, Value)>>,
}
struct Peer {
    origin: String,
    state: Arc<PeerState>,
    stop: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}
async fn upstream(
    State(state): State<Arc<PeerState>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let count = if state.family == "google" {
        body.get("requests")
            .and_then(Value::as_array)
            .map_or(1, Vec::len)
    } else {
        body.get("input")
            .or_else(|| body.get("texts"))
            .unwrap()
            .as_array()
            .unwrap()
            .len()
    };
    let partial = state.partial.swap(false, Ordering::SeqCst);
    let call = {
        let mut seen = state.seen.lock().unwrap();
        seen.push((headers, body.clone()));
        seen.len()
    };
    if call >= state.delay_after.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(state.delay_ms.load(Ordering::SeqCst))).await;
    }
    let distinct = state.distinct.load(Ordering::SeqCst);
    let vectors: Vec<_> = (0..count)
        .map(|index| {
            if distinct {
                json!(text_vector(body["input"][index].as_str().unwrap()))
            } else if partial && index == 1 {
                json!([0.5])
            } else {
                json!(
                    (0..state.width.load(Ordering::SeqCst))
                        .map(|index| if index == 0 { 0.25 } else { 0.75 })
                        .collect::<Vec<_>>()
                )
            }
        })
        .collect();
    let body = match state.family {
        "cohere" => {
            json!({"embeddings":{"float":vectors},"meta":{"billed_units":{"input_tokens":count}}})
        }
        "google" if count == 1 => {
            json!({"embedding":{"values":vectors[0]},"usageMetadata":{"promptTokenCount":count}})
        }
        "google" => {
            json!({"embeddings":vectors.into_iter().map(|vector|json!({"values":vector})).collect::<Vec<_>>(),"usageMetadata":{"promptTokenCount":count}})
        }
        _ => {
            json!({"data":vectors.into_iter().enumerate().rev().map(|(index,vector)|json!({"index":index,"embedding":vector})).collect::<Vec<_>>(),"usage":{"tokens":count}})
        }
    };
    let mut response = Response::new(Body::from(body.to_string()));
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
}
fn text_vector(text: &str) -> [f32; 2] {
    [text.len() as f32, text.bytes().map(f32::from).sum::<f32>()]
}
impl Peer {
    async fn new(family: &'static str, partial: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(PeerState {
            family,
            distinct: AtomicBool::new(false),
            partial: AtomicBool::new(partial),
            width: AtomicUsize::new(2),
            delay_ms: AtomicU64::new(0),
            delay_after: AtomicUsize::new(1),
            seen: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .route("/embeddings", post(upstream))
            .route("/alternative", post(upstream))
            .route("/other/models/fixture:batchEmbedContents", post(upstream))
            .route("/models/fixture:embedContent", post(upstream))
            .route("/models/fixture:batchEmbedContents", post(upstream))
            .with_state(state.clone());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let join = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            origin,
            state,
            stop,
            join,
        }
    }
    fn configuration(&self, protocol: &str, headers: HeaderMap) -> RemoteEmbeddings {
        let client = HttpClient::new(HttpOptions {
            request_body_bytes: 4096,
            response_body_bytes: 16384,
            max_in_flight: 2,
            allow_loopback_http: true,
            ..HttpOptions::default()
        })
        .unwrap();
        let google = self.state.family == "google";
        RemoteEmbeddings {
            client,
            protocol: protocol.into(),
            endpoint: format!(
                "{}{}",
                self.origin,
                if google {
                    "/models/fixture:embedContent"
                } else {
                    "/embeddings"
                }
            ),
            batch_endpoint: google
                .then(|| format!("{}/models/fixture:batchEmbedContents", self.origin)),
            model: if google {
                "models/fixture"
            } else {
                "fixture-model"
            }
            .into(),
            dimensions: 2,
            request_dimensions: (protocol == "openai-compatible").then_some(2),
            google_family: google.then_some(GoogleFamily::Gemini2),
            headers,
            max_batch: 2,
            max_input_bytes: 64 + 8 * GoogleFamily::Gemini2.max_input_prefix_bytes(),
        }
    }
    fn backend(&self, protocol: &str, headers: HeaderMap) -> Arc<EmbeddingBackend> {
        Arc::new(EmbeddingBackend::remote(self.configuration(protocol, headers)).unwrap())
    }
    fn hits(&self) -> usize {
        self.state.seen.lock().unwrap().len()
    }
    async fn close(self) {
        self.stop.send(()).unwrap();
        self.join.await.unwrap();
    }
}
async fn send(server: &Server, auth: &[(&str, &str)], body: &str) -> Reply {
    server
        .send_headers("POST", PATH, body.as_bytes(), auth)
        .await
}
fn error(reply: &Reply, status: u16, code: &str) {
    assert_eq!(reply.status.as_u16(), status, "{}", reply.json());
    assert_eq!(reply.json()["error"]["code"], code);
    let keys: Vec<_> = reply.json().as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["error"]);
    assert!(reply.json().get("data").is_none());
    let text = String::from_utf8_lossy(&reply.body);
    for canary in [
        "gb_at_",
        "gb_sc_",
        "fixture-secret",
        "private/broker.db",
        "SELECT",
    ] {
        assert!(!text.contains(canary));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn namespace_components_credentials_and_observed_multibatch_usage() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let peer = Peer::new("openai", false).await;
    for variant in (0..11).filter(|variant| *variant != 5) {
        peer.state.width.store(2, Ordering::SeqCst);
        let mut remote = peer.configuration("openai-compatible", HeaderMap::new());
        let mut http = config();
        match variant {
            1 => {
                let mut value = HeaderValue::from_static("header-key-canary-170b");
                value.set_sensitive(true);
                remote.headers.insert("x-api-key", value);
            }
            2 => remote.protocol = "openai-embeddings-v1".into(),
            3 => remote.endpoint = format!("{}/alternative", peer.origin),
            4 => remote.model = "another-fixture-model".into(),
            6 => remote.request_dimensions = None,
            9 => http.model_revision = "fixture-model-r2".into(),
            10 => http.recipe = "retrieval-v2".into(),
            7 => {
                remote.dimensions = 3;
                remote.request_dimensions = Some(3);
                http.dimensions = n(3);
                peer.state.width.store(3, Ordering::SeqCst);
            }
            _ => {}
        }
        let backend = Arc::new(EmbeddingBackend::remote(remote).unwrap());
        let server = Server::router(
            embeddings(
                std::sync::Arc::new(
                    broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
                ),
                http,
                backend.clone(),
            )
            .unwrap(),
        )
        .await;
        let before = peer.hits();
        let body = if variant == 8 {
            r#"{"input":"reuse","input_type":"query"}"#
        } else {
            r#"{"input":"reuse"}"#
        };
        let reply = send(&server, &[], body).await;
        assert_eq!(reply.status.as_u16(), 200, "variant={variant}");
        assert_eq!(
            reply.headers["x-graphit-cache"],
            if variant == 1 { "HIT" } else { "MISS" }
        );
        assert_eq!(peer.hits() - before, usize::from(variant != 1));
        let hit = send(&server, &[], body).await;
        assert_eq!(hit.headers["x-graphit-cache"], "HIT");
        server.close().await;
        backend.stop();
    }
    peer.state.width.store(2, Ordering::SeqCst);
    assert_eq!(peer.hits(), 9);
    assert_eq!(
        f.db()
            .query_row("SELECT count(*) FROM embedding_vectors", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        9
    );
    let backend = peer.backend("openai-compatible", HeaderMap::new());
    let server = Server::router(
        embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
            ),
            config(),
            backend.clone(),
        )
        .unwrap(),
    )
    .await;
    let body = r#"{"input":["m1","m2","m3","m4","m5"]}"#;
    let before = peer.hits();
    let reply = send(&server, &[], body).await;
    assert_eq!(reply.status.as_u16(), 200);
    assert_eq!(
        reply.json()["usage"],
        json!([{"tokens":2},{"tokens":2},{"tokens":1}])
    );
    assert_eq!(peer.hits() - before, 3);
    let hit = send(&server, &[], body).await;
    assert_eq!(hit.headers["x-graphit-cache"], "HIT");
    assert!(hit.json().get("usage").is_none());
    f.db()
        .execute("UPDATE embedding_vectors SET embedding=x'00'", [])
        .unwrap();
    error(&send(&server, &[], body).await, 503, "upstream_failed");
    assert_eq!(peer.hits() - before, 3);
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn google_configured_dimensions_family_and_batch_route_change_namespace() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let peer = Peer::new("google", false).await;
    for variant in 0..4 {
        let mut remote = peer.configuration("google", HeaderMap::new());
        if variant == 1 {
            remote.request_dimensions = Some(2);
        }
        if variant == 2 {
            remote.google_family = Some(GoogleFamily::Gemini1);
        }
        if variant == 3 {
            remote.batch_endpoint = Some(format!(
                "{}/other/models/fixture:batchEmbedContents",
                peer.origin
            ));
        }
        let backend = Arc::new(EmbeddingBackend::remote(remote).unwrap());
        let server = Server::router(
            embeddings(
                std::sync::Arc::new(
                    broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
                ),
                config(),
                backend.clone(),
            )
            .unwrap(),
        )
        .await;
        let reply = send(&server, &[], r#"{"input":["google","batch"]}"#).await;
        assert_eq!(reply.status.as_u16(), 200);
        assert_eq!(reply.headers["x-graphit-cache"], "MISS");
        {
            let observed = peer.state.seen.lock().unwrap();
            let body = &observed.last().unwrap().1;
            assert_eq!(
                body["requests"][0]["embedContentConfig"]
                    .get("outputDimensionality")
                    .and_then(Value::as_u64),
                if variant == 1 { Some(2) } else { None }
            );
            assert!(observed.last().unwrap().0.get("x-goog-api-key").is_none());
        }
        server.close().await;
        backend.stop();
    }
    assert_eq!(peer.hits(), 4);
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_opaque_proof_expiry_during_later_batch_cannot_publish_earlier_vectors() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "authenticated", "");
    let peer = Peer::new("openai", false).await;
    peer.state.delay_after.store(2, Ordering::SeqCst);
    peer.state.delay_ms.store(1500, Ordering::SeqCst);
    let backend = peer.backend("openai", HeaderMap::new());
    let server = Server::router(
        embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
            ),
            config(),
            backend.clone(),
        )
        .unwrap(),
    )
    .await;
    f.db()
        .execute(
            "UPDATE local_tokens SET expires_at=?1 WHERE token_id='alice'",
            [opaque::now() + 1_000_000],
        )
        .unwrap();
    let auth = format!("Bearer {}", f.access);
    let started = Instant::now();
    let reply = send(
        &server,
        &[("authorization", &auth)],
        r#"{"input":["a","b","c"]}"#,
    )
    .await;
    error(&reply, 401, "unauthenticated");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(peer.hits(), 2);
    assert_eq!(
        f.db()
            .query_row("SELECT count(*) FROM embedding_vectors", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    peer.state.delay_ms.store(0, Ordering::SeqCst);
    f.db()
        .execute(
            "UPDATE local_tokens SET expires_at=?1 WHERE token_id='alice'",
            [opaque::now() + 60_000_000],
        )
        .unwrap();
    let reply = send(&server, &[("authorization", &auth)], r#"{"input":"a"}"#).await;
    assert_eq!(reply.status.as_u16(), 200);
    assert_eq!(reply.headers["x-graphit-cache"], "MISS");
    assert_eq!(peer.hits(), 3);
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_families_cache_only_valid_complete_items_and_retry_only_unique_misses() {
    for (family, protocol) in [
        ("openai", "openai-compatible"),
        ("cohere", "cohere"),
        ("voyage", "voyage"),
        ("google", "google"),
    ] {
        let f = Fixture::new().await;
        let issuer = ingress::fixture::Fixture::new().await;
        grants(&f, "global", "");
        let peer = Peer::new(family, true).await;
        let mut headers = HeaderMap::new();
        let mut value = HeaderValue::from_static("Custom fixture-secret");
        value.set_sensitive(true);
        headers.insert("x-fixture-auth", value);
        let backend = peer.backend(protocol, headers);
        let router = embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
            ),
            config(),
            backend.clone(),
        )
        .unwrap();
        let server = Server::router(router).await;
        let body = r#"{"input":["a","b","a","c"],"input_type":" QUERY "}"#;
        error(&send(&server, &[], body).await, 503, "upstream_failed");
        assert_eq!(peer.hits(), 1, "family={family}");
        assert_eq!(
            f.db()
                .query_row("SELECT count(*) FROM embedding_vectors", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let reply = send(&server, &[], body).await;
        assert_eq!(reply.status.as_u16(), 200, "{}", reply.json());
        assert_eq!(reply.headers["x-graphit-cache"], "MISS");
        assert_eq!(reply.headers["x-graphit-space-id"], config().space_id());
        assert!(
            reply
                .headers
                .keys()
                .all(|name| !name.as_str().starts_with("x-graphit-embedding"))
        );
        let mut json = reply.json();
        assert!(json.as_object_mut().unwrap().remove("usage").is_some());
        let row = json!({"object":"embedding","embedding":[0.25,0.75]});
        let rows: Vec<_> = (0..4)
            .map(|index| {
                let mut row = row.clone();
                row["index"] = json!(index);
                row
            })
            .collect();
        assert_eq!(
            json,
            json!({"object":"list","data":rows,"model":"fixture-model"})
        );
        assert_eq!(peer.hits(), 2);
        let hit = send(&server, &[], body).await;
        assert_eq!(hit.status.as_u16(), 200);
        assert_eq!(hit.headers["x-graphit-cache"], "HIT");
        assert!(hit.json().get("usage").is_none());
        assert_eq!(peer.hits(), 2);
        {
            let seen = peer.state.seen.lock().unwrap();
            for (headers, body) in seen.iter() {
                assert_eq!(headers["x-fixture-auth"], "Custom fixture-secret");
                assert!(headers.get("authorization").is_none());
                if protocol == "openai-compatible" {
                    assert_eq!(body["dimensions"], 2);
                }
            }
            let second = &seen[1].1;
            if family == "google" {
                assert_eq!(second["requests"].as_array().unwrap().len(), 2);
            } else {
                assert_eq!(
                    second[if family == "cohere" { "texts" } else { "input" }],
                    json!(["b", "c"])
                );
            }
        }
        server.close().await;
        backend.stop();
        peer.close().await;
        f.store.close().await.unwrap();
        issuer.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn genuine_ingresses_reauthorize_hits_and_reject_invalid_credentials_before_decode() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    let jwt = ingress::jwt(&issuer).await;
    // Leave OS TLS validation to its own tests. This route exercises real
    // discovery, JWKS, JWT verification and authorization using local HTTP.
    let mut external = ingress::upstream::UpstreamFixture::loopback_http().await;
    let mut provider = ingress::config(&external.issuer, &[], false, None);
    provider.allow_loopback_http = true;
    provider.trusted_ca_pem = None;
    let trust = ingress::trust(vec![provider]);
    let upstream = external.sign(&external.claims(), "upstream-key", "at+jwt");
    let peer = Peer::new("openai", false).await;
    let backend = peer.backend("openai", HeaderMap::new());
    let server = Server::router(
        embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store)
                    .with_native(issuer.verifier())
                    .with_upstream(Some(trust)),
            ),
            config(),
            backend.clone(),
        )
        .unwrap(),
    )
    .await;
    grants(&f, "global", "");
    let first = send(&server, &[], r#"{"input":"cache-me"}"#).await;
    assert_eq!(first.status.as_u16(), 200, "{}", first.json());
    let human = format!("Bearer {}", f.access);
    let service = format!("Bearer {}", f.service);
    let native = format!("Bearer {}", jwt.as_str());
    let federated = format!("Bearer {}", upstream.as_str());
    for (ingress, raw) in [
        ("opaque human", &human),
        ("opaque service", &service),
        ("native JWT", &native),
        ("federated JWT", &federated),
    ] {
        grants(&f, "authenticated", "");
        let reply = send(
            &server,
            &[("authorization", raw)],
            r#"{"input":"cache-me"}"#,
        )
        .await;
        assert_eq!(reply.status.as_u16(), 200, "{ingress}: {}", reply.json());
        assert_eq!(reply.headers["x-graphit-cache"], "HIT", "{ingress}");
    }
    assert_eq!(external.hits(), 2, "federated discovery and JWKS");
    for (kind, principal) in [
        ("user", " alice "),
        ("organization", "org"),
        ("team", "z"),
        ("subject", "local|alice-subject"),
        ("subject", "alice-subject"),
    ] {
        grants(&f, kind, principal);
        assert_eq!(
            send(
                &server,
                &[("authorization", &human)],
                r#"{"input":"cache-me"}"#
            )
            .await
            .status
            .as_u16(),
            200
        );
    }
    grants(&f, "user", "ali*");
    error(
        &send(&server, &[("authorization", &human)], "malformed").await,
        403,
        "forbidden",
    );
    grants(&f, "anonymous", "");
    for headers in [
        vec![("authorization", "Bearer invalid")],
        vec![("authorization", "Basic invalid")],
        vec![
            ("authorization", human.as_str()),
            ("authorization", human.as_str()),
        ],
    ] {
        let reply = send(&server, &headers, "malformed").await;
        error(&reply, 401, "unauthenticated");
        assert_eq!(reply.headers["www-authenticate"], "Bearer");
    }
    error(
        &send(&server, &[("authorization", &human)], "malformed").await,
        403,
        "forbidden",
    );
    assert_eq!(peer.hits(), 1);
    grants(&f, "global", "");
    f.db()
        .execute("DELETE FROM local_tokens WHERE token_id='alice'", [])
        .unwrap();
    error(
        &send(
            &server,
            &[("authorization", &human)],
            r#"{"input":"cache-me"}"#,
        )
        .await,
        401,
        "unauthenticated",
    );
    assert_eq!(peer.hits(), 1);
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
    external.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_input_and_closed_disabled_errors_do_not_infer() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let peer = Peer::new("openai", false).await;
    let backend = peer.backend("openai", HeaderMap::new());
    let server = Server::router(
        embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store).with_native(issuer.verifier()),
            ),
            config(),
            backend.clone(),
        )
        .unwrap(),
    )
    .await;
    for body in [
        "{}",
        r#"{"input":null}"#,
        r#"{"input":[]}"#,
        r#"{"input":7}"#,
        r#"{"input":["a",7]}"#,
        r#"{"input":" \t"}"#,
        r#"{"input":"a","input_type":3}"#,
        r#"{"input":"a","input_type":"invalid"}"#,
        r#"{"input":["1","2","3","4","5","6","7","8","9"]}"#,
    ] {
        error(&send(&server, &[], body).await, 400, "invalid_request");
    }
    for body in [
        "malformed",
        r#"{"input":"a","model":"x"}"#,
        r#"{"input":"a","route":"x"}"#,
        r#"{"input":"a","input":"b"}"#,
        r#"{"input":null,"input":null}"#,
        r#"{"input":"a","input_type":null,"input_type":null}"#,
        r#"{"input":"a"} {}"#,
    ] {
        error(&send(&server, &[], body).await, 400, "invalid_json");
    }
    error(
        &send(&server, &[], &json!({"input":"x".repeat(65)}).to_string()).await,
        400,
        "request_too_large",
    );
    assert_eq!(peer.hits(), 0);
    backend.stop();
    error(
        &send(&server, &[], r#"{"input":"a"}"#).await,
        503,
        "upstream_failed",
    );
    assert_eq!(peer.hits(), 0);
    server.close().await;
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
    let disabled = Server::router(disabled_embeddings_router()).await;
    error(
        &send(&disabled, &[], "malformed").await,
        404,
        "capability_disabled",
    );
    disabled.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genuine_jwt_expiry_cuts_off_locked_acl_and_keeps_earliest_cause() {
    let f = Fixture::new().await;
    let issuer_url = ingress::fixture::ISSUER;
    let audience = ingress::fixture::AUDIENCE;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let issuer =
        BrokerAccessIssuer::new(issuer_url, audience, "fixture", &key.serialize_der()).unwrap();
    let native = Arc::new(
        BrokerAccessVerifier::new(issuer_url, audience, None, issuer.jwks(), n(8192)).unwrap(),
    );
    let peer = Peer::new("openai", false).await;
    let backend = peer.backend("openai", HeaderMap::new());
    let mut http = config();
    http.request_timeout = Duration::from_secs(3);
    let server = Server::router(
        embeddings(
            std::sync::Arc::new(
                broker_control::Control::clone(&f.store)
                    .with_native(native.clone())
                    .with_upstream(None),
            ),
            http,
            backend.clone(),
        )
        .unwrap(),
    )
    .await;
    grants(&f, "authenticated", "");
    // This ingress test needs a valid token near expiry, not a new token exchange.
    // Start with a pre-aged 60-second token signed by the real Broker issuer.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires_at = now + 5;
    let original = Instant::now() + Duration::from_secs(6);
    let jwt = issuer
        .sign_access(
            BrokerAccessTokenInput {
                subject: "fixture-subject",
                client_id: "graphit-cli",
                resource: None,
                scope: "openid",
                jti: "embedding-expiry-fixture",
                issued_at: expires_at - 60,
                expires_at,
                preferred_username: None,
                name: None,
                email: None,
                organization: None,
                groups: &[],
                roles: &[],
            },
            original,
        )
        .unwrap();
    let bearer = format!("Bearer {jwt}");
    let headers = [("Authorization", bearer.as_str())];
    let body = r#"{"input":"acl-lock"}"#;
    assert_eq!(send(&server, &headers, body).await.status.as_u16(), 200);
    assert_eq!(peer.hits(), 1);
    {
        let prepared = config();
        let retained = broker_control::Control::clone(&f.store)
            .with_native(native.clone())
            .admit_model(
                broker_control::ModelKind::Embeddings,
                Some(&jwt),
                &prepared.local_audience,
                &prepared.required_scopes,
                original,
            )
            .await
            .unwrap();
        let expiry = retained.deadline();
        assert!(expiry < original);
        tokio::time::sleep_until((expiry - Duration::from_secs(1)).into()).await;
        retained.check().unwrap();
        let mut db = f.db();
        let writer = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        // Reads see a snapshot beside the writer; storing a new vector must wait for it.
        let started = Instant::now();
        let reply = send(&server, &headers, r#"{"input":"acl-lock-miss"}"#).await;
        assert_eq!(reply.status.as_u16(), 401);
        assert_eq!(reply.json()["error"]["code"], "unauthenticated");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "proof cutoff must precede the request Original"
        );
        assert_eq!(peer.hits(), 2, "the miss reached the provider");
        writer.rollback().unwrap();
        tokio::time::sleep_until((original + Duration::from_millis(10)).into()).await;
        assert!(
            matches!(
                retained.check(),
                Err(ref e) if e.kind == broker_control::ErrorKind::Unauthenticated
            ),
            "proof expiry remains the earliest cause after both real cutoffs"
        );
    }
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
}

/// Every text the peer received, in arrival order.
fn sent_texts(peer: &Peer) -> Vec<String> {
    peer.state
        .seen
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(_, body)| body["input"].as_array().unwrap().clone())
        .map(|text| text.as_str().unwrap().to_owned())
        .collect()
}
/// A distinct-vector peer and a route with room for `inputs` texts per request.
async fn distinct_route(
    f: &Fixture,
    issuer: &ingress::fixture::Fixture,
    inputs: usize,
) -> (Peer, Arc<EmbeddingBackend>, Arc<EmbeddingCache>, Server) {
    let peer = Peer::new("openai", false).await;
    peer.state.distinct.store(true, Ordering::SeqCst);
    let mut remote = peer.configuration("openai-compatible", HeaderMap::new());
    remote.max_batch = 16;
    remote.max_input_bytes = inputs * 32;
    let backend = Arc::new(EmbeddingBackend::remote(remote).unwrap());
    let mut http = config();
    http.max_batch = n(inputs);
    http.max_input_bytes = n(inputs * 32);
    http.request_body_bytes = n(inputs * 64);
    http.response_body_bytes = n(inputs * 128);
    let control = Arc::new(Control::clone(&f.store).with_native(issuer.verifier()));
    let cache = Arc::new(EmbeddingCache::new(&control, http.cache).unwrap());
    let router = embeddings_router(control, http, backend.clone(), cache.clone()).unwrap();
    (peer, backend, cache, Server::router(router).await)
}
fn assert_vectors(reply: &Reply, texts: &[&str]) {
    assert_eq!(reply.status.as_u16(), 200, "{}", reply.json());
    let rows = reply.json()["data"].as_array().unwrap().clone();
    assert_eq!(rows.len(), texts.len());
    for (index, (row, text)) in rows.iter().zip(texts).enumerate() {
        assert_eq!(row["index"], index);
        assert_eq!(row["embedding"], json!(text_vector(text)), "{text}");
    }
}
fn body(texts: &[&str]) -> String {
    json!({ "input": texts }).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_hits_and_repeated_inputs_send_only_new_text_once_in_request_order() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let (peer, backend, cache, server) = distinct_route(&f, &issuer, 8).await;
    let first = ["alpha", "beta", "alpha", "gamma", "beta"];
    let reply = send(&server, &[], &body(&first)).await;
    assert_vectors(&reply, &first);
    assert_eq!(reply.headers["x-graphit-cache"], "MISS");
    assert_eq!(sent_texts(&peer), ["alpha", "beta", "gamma"]);
    // Cached, new and repeated inputs interleaved: only the new text goes out, once.
    let second = ["delta", "gamma", "alpha", "delta", "beta"];
    let reply = send(&server, &[], &body(&second)).await;
    assert_vectors(&reply, &second);
    assert_eq!(reply.headers["x-graphit-cache"], "MISS");
    assert_eq!(sent_texts(&peer), ["alpha", "beta", "gamma", "delta"]);
    let third = ["beta", "delta", "beta"];
    let reply = send(&server, &[], &body(&third)).await;
    assert_vectors(&reply, &third);
    assert_eq!(reply.headers["x-graphit-cache"], "HIT");
    assert_eq!(peer.hits(), 2);
    // The same text as a query is another entry.
    let reply = send(&server, &[], r#"{"input":["alpha"],"input_type":"query"}"#).await;
    assert_eq!(reply.headers["x-graphit-cache"], "MISS");
    assert_eq!(peer.hits(), 3);
    cache.flush().await.unwrap();
    let status = cache.status().await.unwrap();
    assert_eq!(status.entries, 5);
    let totals = status.spaces[0].totals;
    assert_eq!(
        (
            totals.requests,
            totals.inputs,
            totals.misses,
            totals.hits,
            totals.duplicates
        ),
        (4, 14, 5, 5, 4)
    );
    // "alpha" 5, "beta" 4, "gamma" 5, "delta" 5 bytes; the query "alpha" 5.
    assert_eq!(totals.upstream_bytes, 5 + 4 + 5 + 5 + 5);
    assert_eq!(totals.saved_bytes, (5 + 4) + (5 + 5 + 4 + 5) + (4 + 5 + 4));
    // The provider reported one token per text; each stored entry keeps its share.
    assert_eq!(totals.upstream_tokens, 5);
    assert_eq!(totals.saved_tokens, 9);
    assert_eq!(status.spaces[0].instance, totals);
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_with_overlapping_inputs_send_each_text_once() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let (peer, backend, cache, server) = distinct_route(&f, &issuer, 8).await;
    peer.state.delay_ms.store(400, Ordering::SeqCst);
    let server = Arc::new(server);
    let first = ["x", "y", "z"];
    let second = ["y", "w", "z"];
    let leader = {
        let server = server.clone();
        tokio::spawn(async move { send(&server, &[], &body(&first)).await })
    };
    // The second request arrives while the first is waiting for the provider.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let follower = send(&server, &[], &body(&second)).await;
    let leader = leader.await.unwrap();
    assert_vectors(&leader, &first);
    assert_vectors(&follower, &second);
    let mut sent = sent_texts(&peer);
    sent.sort();
    assert_eq!(sent, ["w", "x", "y", "z"]);
    cache.flush().await.unwrap();
    let totals = cache.status().await.unwrap().spaces[0].totals;
    assert_eq!((totals.misses, totals.shared, totals.hits), (4, 2, 0));
    Arc::try_unwrap(server).ok().unwrap().close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}

/// The measured scenario: 100 texts, then 100 of which 90 were already embedded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ninety_percent_repeat_sends_only_the_ten_percent_new_texts() {
    let f = Fixture::new().await;
    let issuer = ingress::fixture::Fixture::new().await;
    grants(&f, "global", "");
    let (peer, backend, cache, server) = distinct_route(&f, &issuer, 100).await;
    let first: Vec<String> = (0..100).map(|i| format!("chunk-{i:03}")).collect();
    let first: Vec<&str> = first.iter().map(String::as_str).collect();
    assert_vectors(&send(&server, &[], &body(&first)).await, &first);
    let sent_first = sent_texts(&peer);
    assert_eq!(sent_first.len(), 100);
    // A new version: chunks 0..9 changed, the other 90 are the same, in another order.
    let changed: Vec<String> = (0..10).map(|i| format!("chunk-{i:03}-v2")).collect();
    let mut second: Vec<&str> = first[10..].iter().rev().copied().collect();
    for (offset, text) in changed.iter().enumerate() {
        second.insert(offset * 9, text);
    }
    assert_eq!(second.len(), 100);
    assert_vectors(&send(&server, &[], &body(&second)).await, &second);
    let sent_second = &sent_texts(&peer)[100..];
    let mut new_texts: Vec<&str> = sent_second.iter().map(String::as_str).collect();
    new_texts.sort();
    assert_eq!(
        new_texts,
        changed.iter().map(String::as_str).collect::<Vec<_>>()
    );
    cache.flush().await.unwrap();
    let totals = cache.status().await.unwrap().spaces[0].totals;
    let second_bytes: u64 = second.iter().map(|t| t.len() as u64).sum();
    let new_bytes: u64 = changed.iter().map(|t| t.len() as u64).sum();
    assert_eq!((totals.hits, totals.misses), (90, 110));
    assert_eq!(totals.saved_bytes, second_bytes - new_bytes);
    println!(
        "measured: first request sent {} texts; second request of {} texts ({} bytes) sent {} \
         texts ({} bytes, {:.1}% of the bytes), {} served from the cache",
        sent_first.len(),
        second.len(),
        second_bytes,
        sent_second.len(),
        new_bytes,
        100.0 * new_bytes as f64 / second_bytes as f64,
        totals.hits,
    );
    server.close().await;
    backend.stop();
    peer.close().await;
    f.store.close().await.unwrap();
    issuer.close().await;
}
