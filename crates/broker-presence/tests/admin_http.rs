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
    the_console_reads_rights_removal_impact_status_and_field_errors,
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
    assert_eq!(
        reply.body,
        json!({"error":{"code":"admin_unauthorized","message":"Administrative authentication required"}})
    );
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

    // Grants: the last write wins and returns the resulting document.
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
    assert!(reply.headers.get(header::ETAG).is_none());
    let created = reply.body["revision"].as_i64().unwrap();
    let stale = [admin[0], ("if-match", "\"1\"")];
    let reply = call(
        &base,
        Method::PUT,
        "/admin/api/v1/grants/read",
        &stale,
        Some(grant),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["revision"], created + 1);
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

const PROJECT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

async fn the_console_reads_rights_removal_impact_status_and_field_errors(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &["platform"]).await;
    f.user("bob", "human", &["platform"]).await;
    f.user("carol", "human", &[]).await;
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    f.bearer(
        "gb_at_alice",
        "alice",
        LOCAL_AUDIENCE,
        &[],
        Duration::from_secs(3600),
    )
    .await;
    f.bearer(
        "gb_at_carol",
        "carol",
        LOCAL_AUDIENCE,
        &[],
        Duration::from_secs(3600),
    )
    .await;
    let (_server, base) = serve(&f).await;
    let admin = [("authorization", "Bearer gb_at_alice")];
    let carol = [("authorization", "Bearer gb_at_carol")];
    let grant = |id: &str, access: &str, principal: &str, caps: &[&str]| json!({"id":id,"name":id,"access":access,"principal":principal,"capabilities":caps,"projects":[PROJECT]});
    let post = |body: Value| {
        call(
            &base,
            Method::POST,
            "/admin/api/v1/grants",
            &admin,
            Some(body),
        )
    };

    // Every console page loads the console; unknown API paths stay JSON 404s.
    let page = reqwest::get(format!("{base}/admin/people/bob"))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(
        page.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/nothing-here",
        &admin,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(code(&reply), "not_found");
    // Only page reads get the console: other methods on unrouted paths are not found either.
    for path in [
        "/admin/people/bob",
        "/admin/api/v1/nothing-here",
        "/admin/auth/nothing-here",
    ] {
        let reply = call(&base, Method::POST, path, &admin, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(code(&reply), "not_found", "{path}");
    }

    // A refused grant names the field and why.
    let reply = post(grant("team-read", "team", "", &["task:read"])).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&reply), "invalid_grant");
    assert_eq!(reply.body["error"]["field"], "principal");
    assert_eq!(reply.body["error"]["reason"], "required");
    // This Broker has no storage: a storage capability alone is inert and saves, but a route it
    // does not serve is refused.
    let mut routed = grant("team-read", "team", "platform", &["s3"]);
    routed["s3_route"] = json!("elsewhere");
    let reply = post(routed).await;
    assert_eq!(
        (
            reply.body["error"]["field"].as_str(),
            reply.body["error"]["reason"].as_str()
        ),
        (Some("s3_route"), Some("unknown_route"))
    );
    let reply = post(
        json!({"id":"bad","name":"bad","access":"user","principal":"bob",
        "capabilities":["task:read"],"projects":["not-a-project"]}),
    )
    .await;
    assert_eq!(reply.body["error"]["field"], "projects");
    assert_eq!(reply.body["error"]["reason"], "invalid_project");

    // The team reads every module; Bob also writes tasks on his own.
    let reply = post(grant(
        "team-read",
        "team",
        "platform",
        &["task:read", "memory:read", "knowledge:read", "ast:read"],
    ))
    .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(reply.body["projects"], json!([{"id":PROJECT}]));
    let reply = post(grant(
        "bob-tasks",
        "user",
        "bob",
        &["task:read", "task:write"],
    ))
    .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let reply = post(grant("team-read", "team", "platform", &["task:read"])).await;
    assert_eq!(reply.body["error"]["field"], "id");
    assert_eq!(reply.body["error"]["reason"], "taken");

    // My projects lists what the caller may do there, evaluated by the Broker.
    let reply = post(grant("alice-hub", "user", "alice", &["hub"])).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let reply = call(&base, Method::GET, "/admin/api/v1/projects", &admin, None).await;
    assert_eq!(reply.body["projects"][0]["id"], PROJECT);
    assert_eq!(
        reply.body["projects"][0]["allowed"],
        json!([
            "hub",
            "task:read",
            "memory:read",
            "knowledge:read",
            "ast:read"
        ])
    );
    let reply = call(
        &base,
        Method::DELETE,
        "/admin/api/v1/grants/alice-hub",
        &admin,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);

    // What can Bob do on the project? Each capability lists the grants that give it.
    let path = format!("/admin/api/v1/access?principal=user:bob&project={PROJECT}");
    let reply = call(&base, Method::GET, &path, &carol, None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = call(&base, Method::GET, &path, &admin, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["known"], true);
    assert_eq!(reply.body["project"], json!({"id":PROJECT}));
    let caps = reply.body["capabilities"].as_array().unwrap();
    let find = |name: &str| {
        caps.iter()
            .find(|c| c["capability"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        find("task:read")["grants"],
        json!(["bob-tasks", "team-read"])
    );
    assert_eq!(find("task:write")["grants"], json!(["bob-tasks"]));
    assert_eq!(find("memory:read")["allowed"], true);
    assert_eq!(find("answer:read")["allowed"], false);
    assert_eq!(find("mesh:read")["allowed"], false);
    assert_eq!(find("hub")["allowed"], false);
    assert_eq!(caps.len(), 20);
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/access?principal=role:x",
        &admin,
        None,
    )
    .await;
    assert_eq!(reply.body["error"]["field"], "principal");

    // Removing the team grant: Alice loses every read; Bob keeps task reads through his own.
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/grants/team-read/impact",
        &admin,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let affected = reply.body["affected"].as_array().unwrap();
    let lost = |who: &str| {
        affected
            .iter()
            .find(|a| a["principal"] == who)
            .map(|a| a["lost"].clone())
    };
    assert_eq!(
        lost("user:alice"),
        Some(
            json!([{"project":{"id":PROJECT},"capabilities":["task:read","memory:read","knowledge:read","ast:read"]}])
        )
    );
    assert_eq!(
        lost("user:bob"),
        Some(
            json!([{"project":{"id":PROJECT},"capabilities":["memory:read","knowledge:read","ast:read"]}])
        )
    );
    assert!(lost("user:carol").is_none());
    assert!(lost("team:platform").is_some());
    let reply = call(
        &base,
        Method::GET,
        "/admin/api/v1/grants/missing/impact",
        &admin,
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    // Status: database health and counts from rows the Broker keeps.
    let reply = call(&base, Method::GET, "/admin/api/v1/status", &admin, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["database"]["status"], "ok");
    assert_eq!(reply.body["storage"]["status"], "disabled");
    assert_eq!(reply.body["models"]["embeddings"]["status"], "disabled");
    assert_eq!(reply.body["counts"]["people"], 3);
    assert_eq!(reply.body["counts"]["admins"], 1);
    assert_eq!(reply.body["counts"]["grants"], 2);
    assert_eq!(reply.body["counts"]["projects"], Value::Null);
    assert_eq!(reply.body["activity"][0]["kind"], "grant");
    let reply = call(&base, Method::GET, "/admin/api/v1/status", &carol, None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);

    // The last administrator cannot lose the role; the refusal names the field.
    let reply = call(
        &base,
        Method::DELETE,
        "/admin/api/v1/role-assignments",
        &admin,
        Some(json!({"subject":format!("local|{}", subject("alice")),"role":"admin"})),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.body["error"]["reason"], "last_admin");
    let reply = call(
        &base,
        Method::POST,
        "/admin/api/v1/local-users",
        &admin,
        Some(json!({"username":"dave","subject":"dave-subject","password":"short"})),
    )
    .await;
    assert_eq!(reply.body["error"]["field"], "password");
    assert_eq!(reply.body["error"]["reason"], "too_short");
}
