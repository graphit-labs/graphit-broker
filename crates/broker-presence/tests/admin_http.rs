//! The administrative HTTP API and admin sign-in over one `Control`.
use broker_control::AdminGrantRoutes;
use broker_presence::{
    AdminCookieHttpConfig, AdminHttpConfig, AdminLocalLoginHttpConfig, admin_local_login_router,
    admin_router,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, PASSWORD, local_login, password_engine, subject},
    server::Server,
};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

backend_test!(
    the_api_authorizes_every_request_by_current_role,
    local_sign_in_issues_a_cookie_session_with_csrf,
);

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
async fn serve(f: &Fixture) -> (Server, String) {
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
    let server = Server::start(api.merge(login)).await;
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
    body: Option<Value>,
) -> Reply {
    let mut request = reqwest::Client::new().request(method, format!("{base}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if let Some(body) = body {
        request = request.json(&body);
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

async fn the_api_authorizes_every_request_by_current_role(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &[]).await;
    f.user("carol", "human", &[]).await;
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    let hour = Duration::from_secs(3600);
    f.bearer("gb_at_alice", "alice", LOCAL_AUDIENCE, &[], hour)
        .await;
    f.bearer("gb_at_carol", "carol", LOCAL_AUDIENCE, &[], hour)
        .await;
    let (server, base) = serve(&f).await;
    let admin = [("authorization", "Bearer gb_at_alice")];
    let carol = [("authorization", "Bearer gb_at_carol")];

    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/session",
        &[("x-request-id", "req-1")],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&reply), "admin_unauthorized");
    assert_eq!(reply.body["request_id"], "req-1");
    assert_eq!(reply.headers["x-request-id"], "req-1");
    let reply = call(&base, Method::GET, "/admin/api/v1/session", &admin, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(reply.body["username"], "alice");
    assert_eq!(reply.body["roles"], json!(["admin", "user"]));
    assert_eq!(reply.body["csrf_token"], "");

    // Users: create, list, and refuse writes from a caller without the permission.
    let bob = json!({"username":"bob","subject":"bob-subject","password":PASSWORD});
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/local-users",
        &carol,
        Some(bob.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&reply), "admin_forbidden");
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/local-users",
        &admin,
        Some(bob.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/local-users",
        &admin,
        Some(bob),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&reply), "user_create_failed");
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/local-users",
        &admin,
        None,
    )
    .await;
    let names: Vec<_> = reply.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["alice", "bob", "carol"]);

    // Roles.
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/roles/auditor",
        &admin,
        Some(json!({"permissions":["grants.read"]})),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/roles/auditor",
        &admin,
        Some(json!({"unknown":1})),
    )
    .await;
    assert_eq!(code(&reply), "invalid_role");
    let assignment = json!({"subject":format!("local|{}", subject("carol")),"role":"auditor"});
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/role-assignments",
        &admin,
        Some(assignment),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = call(&base, Method::GET, "/admin/api/v1/grants", &carol, None).await;
    assert_eq!(reply.status, StatusCode::OK);

    // Grants: ETag revisions and If-Match.
    let grant = json!({"id":"read","name":"Read","access":"authenticated","capabilities":["task:read"],"projects":["*"]});
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/grants",
        &admin,
        Some(grant.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let etag = reply.headers[header::ETAG].to_str().unwrap().to_owned();
    assert_eq!(etag, format!("\"{}\"", reply.body["revision"]));
    let stale = [admin[0], ("if-match", "\"1\"")];
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/grants/read",
        &stale,
        Some(grant.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(code(&reply), "revision_conflict");
    let bad = [admin[0], ("if-match", "abc")];
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/grants/read",
        &bad,
        Some(grant.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::PRECONDITION_REQUIRED);
    let current = [admin[0], ("if-match", etag.as_str())];
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/grants/read",
        &current,
        Some(grant),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = call(&base, Method::GET, "/admin/api/v1/config", &admin, None).await;
    assert_eq!(reply.body["yaml"], "server: {}");
    let reply = call(&base, Method::GET, "/admin/api/v1/projects", &carol, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    server.stop().await;
}

async fn local_sign_in_issues_a_cookie_session_with_csrf(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", true).await;
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    let (server, base) = serve(&f).await;
    let reply = call(&base, Method::GET, "/admin/api/v1/login-options", &[], None).await;
    assert_eq!(reply.body["local"], true);
    let reply = call(
        &base,
        Method::POST,
        "/admin/auth/local",
        &[],
        Some(json!({"username":"alice","password":"wrong password"})),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&reply), "local_login_failed");
    // The mandatory password change comes first.
    let reply = call(
        &base,
        Method::POST,
        "/admin/auth/local",
        &[],
        Some(json!({"username":"alice","password":PASSWORD})),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["status"], "password-change");
    let challenge = reply.body["challenge_token"].as_str().unwrap().to_owned();
    let reply = call(&base, Method::POST, "/admin/auth/local/continue", &[], Some(json!({"challenge_token":challenge,"new_password":"another sufficiently long password"}))).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let set = reply.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax"));
    let cookie = set.split(';').next().unwrap().to_owned();
    let with_cookie = [("cookie", cookie.as_str())];

    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/session",
        &with_cookie,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let csrf = reply.body["csrf_token"].as_str().unwrap().to_owned();
    assert_eq!(csrf.len(), 43);
    // Cookie writes need the CSRF token; reads do not.
    let body = json!({"permissions":["grants.read"]});
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/roles/auditor",
        &with_cookie,
        Some(body.clone()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&reply), "csrf_failed");
    let writing = [with_cookie[0], ("x-csrf-token", csrf.as_str())];
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/roles/auditor",
        &writing,
        Some(body),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = call(
        &base,
        Method::POST,
        "/admin/auth/logout",
        &with_cookie,
        None,
    )
    .await;
    assert_eq!(code(&reply), "csrf_failed");
    let reply = call(&base, Method::POST, "/admin/auth/logout", &writing, None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(
        reply.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .starts_with("graphit_admin_session=;")
    );
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/session",
        &with_cookie,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    server.stop().await;
}
