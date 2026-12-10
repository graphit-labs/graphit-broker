//! Required Hub artifacts: the console's cookie routes and the client projection.
use broker_control::AdminGrantRoutes;
use broker_presence::{
    AdminCookieHttpConfig, AdminHttpConfig, AdminLocalLoginHttpConfig, DocumentHttpConfig,
    admin_local_login_router, admin_router, required_artifacts_router,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, PASSWORD, local_login, password_engine, subject},
    server::Server,
};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, path::Path, sync::Arc, time::Duration};

backend_test!(required_artifacts_are_edited_by_admins_and_served_to_clients);

const PRODUCER: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
async fn serve(f: &Fixture, file: &Path) -> (Server, String) {
    let cookie = Some(AdminCookieHttpConfig {
        ttl: Duration::from_secs(3600),
        secure: false,
    });
    let api = admin_router(
        f.control.clone(),
        password_engine().await,
        AdminHttpConfig {
            request_timeout: Duration::from_secs(20),
            body_bytes: n(65536),
            response_json_bytes: n(65536),
            local_audience: Some(LOCAL_AUDIENCE.into()),
            local_scopes: Vec::new(),
            cookie,
            provider_command: "graphit login".into(),
            configuration_yaml: "server: {}".into(),
            routes: Arc::new(AdminGrantRoutes::new(Vec::new(), String::new()).unwrap()),
            service_credential_audience: LOCAL_AUDIENCE.into(),
            service_credential_max_ttl: Duration::from_secs(86400),
            platform: Default::default(),
            indexing: None,
            mesh: None,
        },
    )
    .unwrap();
    let login = admin_local_login_router(
        f.control.clone(),
        AdminLocalLoginHttpConfig {
            body_bytes: n(65536),
            response_json_bytes: n(65536),
            request_timeout: Duration::from_secs(20),
            cookie,
        },
        Some(local_login(false).await),
    )
    .unwrap();
    let documents = required_artifacts_router(
        f.control.clone(),
        DocumentHttpConfig {
            file: file.to_owned(),
            timeout: Duration::from_secs(20),
            audience: LOCAL_AUDIENCE.into(),
        },
    );
    let server = Server::start(api.merge(login).merge(documents)).await;
    let base = format!("http://{}", server.address);
    (server, base)
}

struct Reply {
    status: StatusCode,
    headers: header::HeaderMap,
    body: Value,
}
async fn call(
    base: &str,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Reply {
    let mut request = reqwest::Client::new().request(method, format!("{base}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if let Some(body) = body {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.bytes().await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply {
        status,
        headers,
        body,
    }
}
fn code(reply: &Reply) -> &str {
    reply.body["error"]["code"].as_str().unwrap_or("")
}
/// A cookie session for a local user who needs no password change: (cookie, CSRF token).
async fn sign_in(base: &str, username: &str) -> (String, String) {
    let reply = call(
        base,
        Method::POST,
        "/admin/auth/local",
        &[],
        Some(json!({"username":username,"password":PASSWORD}).to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let set = reply.headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = set.split(';').next().unwrap().to_owned();
    let reply = call(
        base,
        Method::GET,
        "/admin/api/v1/session",
        &[("cookie", cookie.as_str())],
        None,
    )
    .await;
    let csrf = reply.body["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

const ADMIN_PATH: &str = "/admin/api/v1/required-artifacts";
const CLIENT_PATH: &str = "/v1/hub/required-artifacts";

async fn required_artifacts_are_edited_by_admins_and_served_to_clients(backend: Backend) {
    let f = Fixture::new(backend).await;
    for name in ["alice", "carol", "dan"] {
        f.human(name, false).await;
    }
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    f.bearer(
        "gb_at_dan",
        "dan",
        LOCAL_AUDIENCE,
        &[],
        Duration::from_secs(3600),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("required-artifacts.json");
    let (server, base) = serve(&f, &file).await;
    let (alice, alice_csrf) = sign_in(&base, "alice").await;
    let admin = [
        ("cookie", alice.as_str()),
        ("x-csrf-token", alice_csrf.as_str()),
    ];
    let client = [("authorization", "Bearer gb_at_dan")];

    // Nothing stored yet: both views are empty.
    let reply = call(&base, Method::GET, ADMIN_PATH, &admin[..1], None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(reply.body, json!({"artifacts":[]}));
    let reply = call(&base, Method::GET, CLIENT_PATH, &client, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, json!({"v":1,"artifacts":[]}));

    // An admin replaces the list with CSRF; the file holds exactly what was accepted.
    let document = json!({"artifacts":[
        {"producer":PRODUCER,"artifact_type":"skill","id":"review","version":"latest","exact":false,"enabled":true},
        {"producer":PRODUCER,"artifact_type":"rule","id":"team/style","version":"1.2.3","exact":true,"enabled":false},
        {"producer":PRODUCER,"artifact_type":"hook","id":"lint.pre-commit.sh","version":"2.1","exact":false,"enabled":true},
    ]});
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &admin[..1],
        Some(document.to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&reply), "csrf_failed");
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &admin,
        Some(document.to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body, document);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap(),
        document
    );

    // Clients see the enabled entries in the admin's order, without `enabled`.
    let reply = call(&base, Method::GET, CLIENT_PATH, &[], None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = call(
        &base,
        Method::GET,
        CLIENT_PATH,
        &[("authorization", "Bearer gb_at_unknown")],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = call(&base, Method::GET, CLIENT_PATH, &client, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.body,
        json!({"v":1,"artifacts":[
            {"producer":PRODUCER,"artifact_type":"skill","id":"review","version":"latest","exact":false},
            {"producer":PRODUCER,"artifact_type":"hook","id":"lint.pre-commit.sh","version":"2.1","exact":false},
        ]})
    );
    // A bearer is not an admin cookie.
    let reply = call(&base, Method::GET, ADMIN_PATH, &client, None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // Invalid documents are refused with the entry and the rule, and change nothing.
    let invalid = json!({"artifacts":[
        {"producer":PRODUCER,"artifact_type":"skill","id":"review","version":"latest","exact":false,"enabled":true},
        {"producer":"not-a-ulid","artifact_type":"skill","id":"x","version":"1","exact":false,"enabled":true},
    ]});
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &admin,
        Some(invalid.to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&reply), "invalid_required_artifact");
    assert_eq!(
        reply.body["error"]["message"],
        "artifact 2: producer must be a project ULID"
    );
    let unknown_field = json!({"artifacts":[{"producer":PRODUCER,"artifact_type":"skill","id":"x","version":"1","exact":false,"enabled":true,"extra":1}]});
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &admin,
        Some(unknown_field.to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let oversized = format!(r#"{{"artifacts":[],"pad":"{}"}}"#, "x".repeat(512 * 1024));
    let reply = call(&base, Method::PUT, ADMIN_PATH, &admin, Some(oversized)).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap(),
        document
    );

    // configuration.read may read but never write; without it the console route is closed.
    let auditor = json!({"permissions":["session.read","configuration.read"]});
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/roles/auditor",
        &admin,
        Some(auditor.to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    f.assign(&format!("local|{}", subject("carol")), "auditor")
        .await;
    let (carol, carol_csrf) = sign_in(&base, "carol").await;
    let carol = [
        ("cookie", carol.as_str()),
        ("x-csrf-token", carol_csrf.as_str()),
    ];
    let reply = call(&base, Method::GET, ADMIN_PATH, &carol[..1], None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, document);
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &carol,
        Some(json!({"artifacts":[]}).to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&reply), "required_artifacts_forbidden");
    let (dan, dan_csrf) = sign_in(&base, "dan").await;
    let dan = [
        ("cookie", dan.as_str()),
        ("x-csrf-token", dan_csrf.as_str()),
    ];
    let reply = call(&base, Method::GET, ADMIN_PATH, &dan[..1], None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = call(
        &base,
        Method::PUT,
        ADMIN_PATH,
        &dan,
        Some(json!({"artifacts":[]}).to_string()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap(),
        document
    );
    server.stop().await;
}
