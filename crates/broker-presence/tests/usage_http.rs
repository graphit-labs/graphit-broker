//! `/v1/usage`: installations read what the usage settings keep and report hourly counts; the
//! Broker stores only what the settings keep, counts a batch once, names people only when the
//! settings say so and keeps the projects each installation serves.
use broker_presence::{DocumentHttpConfig, UsageHttpConfig, usage_router};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE},
    server::Server,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

backend_test!(reports_follow_the_settings_and_count_once,);

const TIMEOUT: Duration = Duration::from_secs(10);
const SERVER: &str = "gb_sc_server";
const ORDERS: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
const SHOP: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";

async fn send(
    server: &Server,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut builder = client.request(method, format!("http://{}{path}", server.address));
    if let Some(bearer) = bearer {
        builder = builder.bearer_auth(bearer);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder.send().await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    let bytes = response.bytes().await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
fn hour() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    now / 3600 * 3600
}
fn report(batch: &str, projects: Value, counts: Value) -> Value {
    json!({
        "batch": batch,
        "installation": {"id": "inst-1", "kind": "local", "version": "0.9.0", "os": "linux",
            "arch": "x86_64", "started_at": hour()},
        "projects": projects,
        "counts": counts,
    })
}
fn count(category: &str, event: &str, detail: &str, project: &str, n: i64) -> Value {
    let version = if project.is_empty() { "" } else { "main" };
    json!({"hour": hour(), "category": category, "event": event, "detail": detail,
        "outcome": "ok", "project": project, "version": version, "count": n})
}
async fn post(server: &Server, bearer: &str, body: Value) -> (StatusCode, Value) {
    send(
        server,
        Method::POST,
        "/v1/usage/events",
        Some(bearer),
        Some(body),
    )
    .await
}
async fn int(f: &Fixture, sql: &str) -> i64 {
    match f.scalar(sql, &[]).await {
        broker_control::db::Value::Int(n) => n,
        broker_control::db::Value::Null => 0,
        other => panic!("{sql}: {other:?}"),
    }
}
fn settings(file: &Path, value: Value) {
    std::fs::write(file, serde_json::to_vec(&value).unwrap()).unwrap();
}

async fn reports_follow_the_settings_and_count_once(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("graphit-server", "service", &[]).await;
    f.bearer(SERVER, "graphit-server", LOCAL_AUDIENCE, &[], TIMEOUT * 360)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("usage-settings.json");
    let server = Server::start(
        usage_router(
            f.control.clone(),
            UsageHttpConfig {
                settings: DocumentHttpConfig {
                    file: file.clone(),
                    timeout: TIMEOUT,
                    audience: LOCAL_AUDIENCE.into(),
                },
            },
        )
        .unwrap(),
    )
    .await;
    let alice = f.jwt("alice", &[], json!({"name": "Alice A."}));

    // Without settings every category is kept, anonymously.
    let (status, policy) = send(&server, Method::GET, "/v1/usage/policy", Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        policy,
        json!({"categories":["installation","project","mcp","web"],"people":false})
    );
    let (status, _) = send(&server, Method::GET, "/v1/usage/policy", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let first = report(
        "01JFZ0000000000000000000A1",
        json!([{"id": ORDERS, "version": "main", "name": "orders"}]),
        json!([
            count("mcp", "tool_call", "graphit_ast_search", ORDERS, 3),
            count("web", "live_turn", "claude", ORDERS, 1),
            count("installation", "daemon_start", "", "", 1),
        ]),
    );
    let (status, body) = post(&server, &alice, first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["counted"], 5);
    assert_eq!(body["policy"]["people"], false);
    // The same batch again counts nothing.
    let (status, body) = post(&server, &alice, first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["counted"], 0);
    assert_eq!(int(&f, "SELECT COUNT(*) FROM usage_counts").await, 3);
    assert_eq!(
        int(
            &f,
            "SELECT count FROM usage_counts WHERE detail='graphit_ast_search'"
        )
        .await,
        3
    );
    assert_eq!(
        int(&f, "SELECT COUNT(*) FROM usage_counts WHERE person<>''").await,
        0
    );
    assert_eq!(int(&f, "SELECT COUNT(*) FROM usage_people").await, 0);
    assert_eq!(
        int(
            &f,
            "SELECT COUNT(*) FROM usage_installations WHERE person=''"
        )
        .await,
        1
    );

    // Counts add up; a project the installation no longer serves leaves its list.
    let (status, body) = post(
        &server,
        &alice,
        report(
            "01JFZ0000000000000000000A2",
            json!([{"id": SHOP, "version": "main", "name": "shop"}]),
            json!([count("mcp", "tool_call", "graphit_ast_search", ORDERS, 2)]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        int(
            &f,
            "SELECT count FROM usage_counts WHERE detail='graphit_ast_search'"
        )
        .await,
        5
    );
    assert_eq!(
        int(
            &f,
            &format!("SELECT COUNT(*) FROM usage_projects WHERE project_id='{SHOP}'")
        )
        .await,
        1
    );
    assert_eq!(int(&f, "SELECT COUNT(*) FROM usage_projects").await, 1);

    // Only MCP calls, naming people: a person's own report is theirs.
    settings(
        &file,
        json!({"categories":["mcp"],"people":true,"retention_days":30}),
    );
    let (_, policy) = send(&server, Method::GET, "/v1/usage/policy", Some(&alice), None).await;
    assert_eq!(policy, json!({"categories":["mcp"],"people":true}));
    let (status, body) = post(
        &server,
        &alice,
        report(
            "01JFZ0000000000000000000A3",
            json!([]),
            json!([
                count("mcp", "tool_call", "graphit_mesh", "", 1),
                count("web", "live_turn", "codex", "", 4),
            ]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["counted"], 1);
    assert_eq!(
        int(&f, "SELECT COUNT(*) FROM usage_counts WHERE detail='codex'").await,
        0
    );
    assert_eq!(
        int(
            &f,
            "SELECT COUNT(*) FROM usage_people WHERE name='Alice A.' AND subject='alice'"
        )
        .await,
        1
    );
    // The project list is not touched while projects are not kept.
    assert_eq!(int(&f, "SELECT COUNT(*) FROM usage_projects").await, 1);

    // A shared server names the person each count is for, or nobody.
    let mut bob = count("mcp", "tool_call", "graphit_search", "", 2);
    bob["person"] = json!({"issuer": "https://broker.example", "subject": "bob", "name": "Bob"});
    let (status, body) = post(
        &server,
        SERVER,
        json!({
            "batch": "01JFZ0000000000000000000B1",
            "installation": {"id": "server-1", "kind": "server", "version": "0.9.0",
                "os": "linux", "arch": "x86_64"},
            "counts": [bob, count("mcp", "tool_call", "graphit_projects", "", 1)],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["counted"], 3);
    assert_eq!(
        int(
            &f,
            "SELECT COUNT(*) FROM usage_counts WHERE installation_id='server-1' AND person<>''"
        )
        .await,
        1
    );
    assert_eq!(int(&f, "SELECT COUNT(*) FROM usage_people").await, 2);

    // Malformed reports are refused whole.
    for bad in [
        {
            let mut r = report("01JFZ0000000000000000000C1", json!([]), json!([]));
            r["counts"] = json!([{"hour": hour() + 1, "category": "mcp", "event": "tool_call",
                "outcome": "ok", "count": 1}]);
            r
        },
        report(
            "01JFZ0000000000000000000C2",
            json!([]),
            json!([count("telemetry", "x", "", "", 1)]),
        ),
        report(
            "not-a-ulid",
            json!([]),
            json!([count("mcp", "tool_call", "", "", 1)]),
        ),
    ] {
        let (status, body) = post(&server, &alice, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, _) = send(
        &server,
        Method::POST,
        "/v1/usage/events",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The dashboard sees both installations, the served project, the named people and every
    // counted event.
    let summary = serde_json::to_value(f.control.usage_summary(30).await.unwrap()).unwrap();
    assert_eq!(summary["totals"]["installations"], 1, "{summary}");
    assert_eq!(summary["totals"]["projects"], 1);
    assert_eq!(summary["totals"]["people"], 2);
    assert_eq!(summary["totals"]["events"], 11);
    assert_eq!(summary["projects"][0]["name"], "shop");
    assert_eq!(summary["daily"][0]["categories"]["mcp"], 9);
    assert_eq!(summary["events"][0]["detail"], "graphit_ast_search");
    assert_eq!(summary["events"][0]["count"], 5);
    let names: Vec<&str> = summary["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"Alice A.") && names.contains(&"Bob"),
        "{names:?}"
    );
    drop(server);
}
