//! `GET /v1/identity` and service credentials beside Broker JWTs on the presence routes: what a
//! Graphit Code installation signed in with a service credential relies on.
use broker_presence::{
    IdentityHttpConfig, InventoryPublishConfig, identity_router, inventory_router,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, Fixture, LOCAL_AUDIENCE, rule},
    server::Server,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, time::Duration};

backend_test!(
    identity_names_the_bearer_and_its_kind,
    presence_accepts_service_credentials_beside_jwts,
);

const TIMEOUT: Duration = Duration::from_secs(10);

async fn send(
    server: &Server,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut builder = client.request(method, format!("http://{}{path}", server.address));
    if let Some(token) = token {
        builder = builder.bearer_auth(token);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder.send().await.unwrap();
    let status = response.status();
    let bytes = response.bytes().await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn identity_names_the_bearer_and_its_kind(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = Server::start(
        identity_router(
            f.control.clone(),
            IdentityHttpConfig {
                audience: LOCAL_AUDIENCE.into(),
                request_timeout: TIMEOUT,
            },
        )
        .unwrap(),
    )
    .await;
    f.user("graphit-server", "service", &["platform"]).await;
    f.bearer(
        "gb_sc_server",
        "graphit-server",
        LOCAL_AUDIENCE,
        &[],
        TIMEOUT * 360,
    )
    .await;
    let (status, body) = send(
        &server,
        Method::GET,
        "/v1/identity",
        Some("gb_sc_server"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["issuer"], "local");
    assert_eq!(body["kind"], "service");
    assert_eq!(body["username"], "graphit-server");
    assert_eq!(body["organization"], "org");
    assert_eq!(body["teams"], json!(["platform"]));
    let left = body["expires_in"].as_u64().unwrap();
    assert!(left > 3000 && left <= 3600, "{left}");

    // A person's Broker JWT is a person.
    let jwt = f.jwt("alice", &[], json!({}));
    let (status, body) = send(&server, Method::GET, "/v1/identity", Some(&jwt), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kind"], "person");
    assert_eq!(body["subject"], "alice");

    // No bearer, an unknown one, one of another audience or a revoked one: 401.
    for token in [None, Some("gb_sc_unknown")] {
        let (status, _) = send(&server, Method::GET, "/v1/identity", token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    f.bearer(
        "gb_sc_other",
        "graphit-server",
        "other-api",
        &[],
        TIMEOUT * 360,
    )
    .await;
    let (status, _) = send(
        &server,
        Method::GET,
        "/v1/identity",
        Some("gb_sc_other"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    f.exec(
        "UPDATE local_tokens SET revoked_at=1 WHERE token_id='gb_sc_server'",
        &[],
    )
    .await;
    let (status, _) = send(
        &server,
        Method::GET,
        "/v1/identity",
        Some("gb_sc_server"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    server.stop().await;
}

async fn presence_accepts_service_credentials_beside_jwts(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.grants(&[rule("people", "authenticated", "", &["presence:*"], &[])])
        .await;
    let server = Server::start(
        inventory_router(
            f.control.clone(),
            true,
            Some(LOCAL_AUDIENCE.into()),
            InventoryPublishConfig {
                required_scopes: Vec::new(),
                body_bytes: NonZeroUsize::new(1024).unwrap(),
                request_timeout: TIMEOUT,
            },
        )
        .unwrap(),
    )
    .await;
    f.user("graphit-server", "service", &[]).await;
    f.bearer(
        "gb_sc_server",
        "graphit-server",
        LOCAL_AUDIENCE,
        &[],
        TIMEOUT * 60,
    )
    .await;
    let jwt = f.jwt("alice", &[], json!({}));
    let body = json!({"projects":[{"project_id":A,"versions":["main"]}]});
    for (instance, token) in [("server", "gb_sc_server"), ("laptop", jwt.as_str())] {
        let (status, reply) = send(
            &server,
            Method::PUT,
            &format!("/v1/instances/{instance}/inventory"),
            Some(token),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{instance}: {reply}");
    }
    // A bearer of another audience is still refused.
    f.bearer(
        "gb_sc_other",
        "graphit-server",
        "other-api",
        &[],
        TIMEOUT * 60,
    )
    .await;
    let (status, _) = send(
        &server,
        Method::PUT,
        "/v1/instances/server/inventory",
        Some("gb_sc_other"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    server.stop().await;
}
