//! The real binary on every database: bootstrap the first administrator, start, answer
//! `/healthz` and `/readyz` (503 while a database server is frozen) and complete a local
//! sign-in round trip.
use broker_test_support::{backend::Backend, backend_test, native};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt;

const BROKER: &str = env!("CARGO_BIN_EXE_graphit-broker");
const PEPPER: &str = "ephemeral-backend-smoke-pepper-32bytes";
const PASSWORD: &str = "first administrator password";
const CHANGED: &str = "changed administrator password";

fn address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn config(root: &Path, addr: SocketAddr, database: Value) -> Value {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    std::fs::write(root.join("signing.pk8"), key.serialize_der()).unwrap();
    let mut value: Value =
        serde_saphyr::from_str(include_str!("fixtures/broker-server.yaml")).unwrap();
    value["server"]["address"] = json!(addr.to_string());
    value["server"]["public_url"] = json!(format!("http://{addr}"));
    value["server"]["shutdown_timeout"] = json!("5s");
    value["database"] = database;
    value["auth"]["issuer"] = json!(format!("http://{addr}"));
    value["auth"]["pepper"] = json!(PEPPER);
    value["auth"].as_object_mut().unwrap().remove("resource");
    let local: Value =
        serde_saphyr::from_str(include_str!("fixtures/admin-local-login.yaml")).unwrap();
    value["auth"]["local"] = local["auth"]["local"].clone();
    value["auth"]["local"]["mfa"]["required"] = json!(false);
    let admin: Value = serde_saphyr::from_str(include_str!("fixtures/admin-cookie.yaml")).unwrap();
    value["administration"] = admin["administration"].clone();
    value["administration"]["cookie_secure"] = json!(false);
    value
}
async fn bootstrap(path: &Path) {
    let mut child = native::command(BROKER)
        .args(["--config", path.to_str().unwrap(), "bootstrap-admin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .await
        .unwrap();
    drop(input);
    let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
async fn json(response: reqwest::Response, status: u16) -> Value {
    assert_eq!(response.status(), status, "{}", response.url().path());
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

async fn server_serves_and_signs_in(backend: Backend) {
    let harness = backend.start().await;
    let root = tempfile::tempdir().unwrap();
    let addr = address();
    let value = config(root.path(), addr, harness.server_yaml(root.path()));
    let path = root.path().join("broker.json");
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    bootstrap(&path).await;
    let child = native::start(BROKER, &path, addr).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let base = format!("http://{addr}");
    let health = json(
        client.get(format!("{base}/healthz")).send().await.unwrap(),
        200,
    )
    .await;
    assert_eq!(health, json!({"status":"ok"}));
    let ready = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(ready.headers()["cache-control"], "no-store");
    let ready = json(ready, 200).await;
    assert_eq!(ready, json!({"status":"ready"}));
    let post = |path: &str, body: Value| {
        client
            .post(format!("{base}{path}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
    };
    let pending = json(
        post(
            "/admin/auth/local",
            json!({"username":"admin","password":PASSWORD}),
        )
        .await
        .unwrap(),
        200,
    )
    .await;
    assert_eq!(pending["status"], "password-change");
    let complete = post(
        "/admin/auth/local/continue",
        json!({"challenge_token":pending["challenge_token"],"new_password":CHANGED}),
    )
    .await
    .unwrap();
    assert_eq!(complete.status(), 204);
    let cookie = complete.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session = json(
        client
            .get(format!("{base}/admin/api/v1/session"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap(),
        200,
    )
    .await;
    assert_eq!(session["username"], "admin");
    assert!(
        session["roles"]
            .as_array()
            .unwrap()
            .contains(&json!("admin"))
    );
    if harness.backend != Backend::Sqlite {
        harness.freeze(true);
        let unready = client.get(format!("{base}/readyz")).send().await;
        let alive = client.get(format!("{base}/healthz")).send().await;
        harness.freeze(false);
        assert_eq!(
            json(unready.unwrap(), 503).await,
            json!({"status":"database_unavailable"})
        );
        assert_eq!(alive.unwrap().status(), 200);
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            while client
                .get(format!("{base}/readyz"))
                .send()
                .await
                .unwrap()
                .status()
                != 200
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        assert!(
            ready.is_ok(),
            "the Broker did not become ready after the thaw"
        );
    }
    native::stop(child, true).await;
}

backend_test!(server_serves_and_signs_in);
