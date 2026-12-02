//! Project access and installation inventory over HTTP, on every backend.
use broker_presence::{
    BrokerProjectAuthorizationHttpConfig, InventoryPublishConfig,
    broker_project_authorization_router, inventory_router,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, B, Fixture, LOCAL_AUDIENCE, rule},
    server::Server,
};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, time::Duration};

backend_test!(
    project_access_answers_for_the_exact_module_and_project,
    native_inventory_publish,
    local_inventory_publish,
);

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
const TIMEOUT: Duration = Duration::from_secs(10);
struct Http {
    server: Server,
    client: reqwest::Client,
}
impl Http {
    async fn new(router: axum::Router) -> Self {
        Self {
            server: Server::start(router).await,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        }
    }
    fn request(&self, method: Method, path: &str, token: Option<&str>) -> RequestBuilder {
        let builder = self
            .client
            .request(method, format!("http://{}{path}", self.server.address));
        match token {
            Some(token) => builder.bearer_auth(token),
            None => builder,
        }
    }
    async fn send(&self, builder: RequestBuilder) -> (StatusCode, Value) {
        let response = builder.send().await.unwrap();
        let status = response.status();
        let body = response.bytes().await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}
#[track_caller]
fn error(reply: (StatusCode, Value), status: u16, code: &str) {
    assert_eq!(reply.0.as_u16(), status, "{}", reply.1);
    assert_eq!(reply.1["error"]["code"], code, "{}", reply.1);
}

async fn project_access_answers_for_the_exact_module_and_project(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.grants(&[rule(
        "a",
        "subject",
        "broker-sub",
        &["task:read", "hub"],
        &[A],
    )])
    .await;
    let config = || BrokerProjectAuthorizationHttpConfig {
        required_scopes: vec!["project-api".into()],
        body_bytes: n(256),
        request_timeout: TIMEOUT,
    };
    let mut bad = config();
    bad.required_scopes = vec!["a b".into()];
    assert!(broker_project_authorization_router(f.control.clone(), bad).is_err());
    let http =
        Http::new(broker_project_authorization_router(f.control.clone(), config()).unwrap()).await;
    let token = f.jwt("broker-sub", &["project-api"], json!({}));
    let ask = |module: &str, action: &str, project: &str| {
        http.request(Method::POST, "/v1/project/access/authorize", Some(&token))
            .json(&json!({"project_id":project,"module":module,"action":action}))
    };
    let (status, body) = http.send(ask("task", "read", A)).await;
    assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
    assert_eq!(
        http.send(ask("hub", "read", A)).await.0,
        StatusCode::NO_CONTENT
    );
    error(http.send(ask("task", "write", A)).await, 403, "forbidden");
    error(http.send(ask("task", "read", B)).await, 403, "forbidden");
    error(
        http.send(ask("hub", "write", A)).await,
        400,
        "invalid_request",
    );
    error(
        http.send(ask("task", "read", "friendly")).await,
        400,
        "invalid_request",
    );
    error(http.send(ask("Task", "read", A)).await, 400, "invalid_json");
    let unscoped = f.jwt("broker-sub", &[], json!({}));
    let reply = http
        .send(
            http.request(
                Method::POST,
                "/v1/project/access/authorize",
                Some(&unscoped),
            )
            .json(&json!({"project_id":A,"module":"task","action":"read"})),
        )
        .await;
    error(reply, 403, "insufficient_scope");
    error(
        http.send(http.request(Method::POST, "/v1/project/access/authorize", None))
            .await,
        401,
        "unauthenticated",
    );
    let big = json!({"project_id":"x".repeat(512),"module":"task","action":"read"});
    error(
        http.send(ask("task", "read", A).json(&big)).await,
        413,
        "body_too_large",
    );
    let plain = http
        .request(Method::POST, "/v1/project/access/authorize", Some(&token))
        .body("{}");
    error(http.send(plain).await, 400, "invalid_json");
    error(
        http.send(http.request(Method::GET, "/v1/project/access/authorize", Some(&token)))
            .await,
        405,
        "method_not_allowed",
    );
    error(
        http.send(http.request(Method::POST, "/v1/other", Some(&token)))
            .await,
        404,
        "not_found",
    );
    http.server.stop().await;
}

fn routes(f: &Fixture, local: Option<&str>) -> axum::Router {
    inventory_router(
        f.control.clone(),
        local.is_none(),
        local.map(Into::into),
        InventoryPublishConfig {
            required_scopes: vec!["presence:publish".into()],
            body_bytes: n(1024),
            request_timeout: TIMEOUT,
        },
    )
    .unwrap()
}
fn put(http: &Http, id: &str, token: &str, body: Value) -> RequestBuilder {
    http.request(
        Method::PUT,
        &format!("/v1/instances/{id}/inventory"),
        Some(token),
    )
    .json(&body)
}

async fn native_inventory_publish(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.grants(&[rule("p", "authenticated", "", &["presence:*"], &[])])
        .await;
    let http = Http::new(routes(&f, None)).await;
    let both = ["presence:publish", "presence:read"];
    let alice = f.jwt("alice", &both, json!({}));
    let bob = f.jwt("bob", &both, json!({}));
    let body = json!({"projects":[{"project_id":A,"versions":["main","branch/ação"]}]});
    for _ in 0..2 {
        let response = put(&http, "station", &alice, body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(response.bytes().await.unwrap().is_empty());
    }
    error(
        http.send(put(&http, "station", &bob, json!({"projects":[]})))
            .await,
        409,
        "owner_conflict",
    );
    error(
        http.send(put(&http, "_bad", &alice, json!({"projects":[]})))
            .await,
        400,
        "invalid_inventory",
    );
    error(
        http.send(put(
            &http,
            "s",
            &alice,
            json!({"projects":[],"owner":"forged"}),
        ))
        .await,
        400,
        "invalid_json",
    );
    error(
        http.send(put(
            &http,
            "s",
            &alice,
            json!({"projects":[{"project_id":A,"versions":["v".repeat(2000)]}]}),
        ))
        .await,
        413,
        "body_too_large",
    );
    let read_only = f.jwt("carol", &["presence:read"], json!({}));
    error(
        http.send(put(&http, "s", &read_only, json!({"projects":[]})))
            .await,
        403,
        "insufficient_scope",
    );
    f.grants(&[rule("p", "authenticated", "", &["presence:read"], &[A])])
        .await;
    error(
        http.send(put(&http, "station", &alice, body.clone())).await,
        403,
        "forbidden",
    );
    f.exec("UPDATE grant_projects SET value='friendly'", &[])
        .await;
    f.exec(
        "UPDATE resource_acl_state SET revision=revision+1 WHERE id=1",
        &[],
    )
    .await;
    error(
        http.send(put(&http, "station", &alice, body)).await,
        503,
        "invalid_policy",
    );
    // A local bearer is not a native credential.
    f.user("dave", "human", &[]).await;
    f.bearer("gb_at_dave", "dave", LOCAL_AUDIENCE, &both, TIMEOUT)
        .await;
    error(
        http.send(put(&http, "s", "gb_at_dave", json!({"projects":[]})))
            .await,
        401,
        "unauthenticated",
    );
    for method in [Method::GET, Method::HEAD] {
        let status = http
            .send(http.request(method, "/v1/instances/station/inventory", Some(&alice)))
            .await
            .0;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }
    error(
        http.send(http.request(Method::GET, "/v1/instances", Some(&alice)))
            .await,
        404,
        "not_found",
    );
    http.server.stop().await;
}

async fn local_inventory_publish(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.grants(&[rule("p", "authenticated", "", &["presence:*"], &[])])
        .await;
    let http = Http::new(routes(&f, Some(LOCAL_AUDIENCE))).await;
    f.user("bob", "human", &[]).await;
    f.bearer(
        "gb_at_bob",
        "bob",
        LOCAL_AUDIENCE,
        &["presence:publish"],
        TIMEOUT * 60,
    )
    .await;
    let (status, _) = http
        .send(put(&http, "b1", "gb_at_bob", json!({"projects":[]})))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Revocation applies to the very next request.
    f.exec(
        "UPDATE local_tokens SET revoked_at=1 WHERE token_id='gb_at_bob'",
        &[],
    )
    .await;
    error(
        http.send(put(&http, "b1", "gb_at_bob", json!({"projects":[]})))
            .await,
        401,
        "unauthenticated",
    );
    let jwt = f.jwt("bob", &["presence:publish"], json!({}));
    error(
        http.send(put(&http, "b1", &jwt, json!({"projects":[]})))
            .await,
        401,
        "unauthenticated",
    );
    http.server.stop().await;
}
