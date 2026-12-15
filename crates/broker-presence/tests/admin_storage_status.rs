//! The status page's storage card follows the Hub catalog read through the route's role, and
//! says why it fails.
use broker_control::AdminGrantRoutes;
use broker_presence::{AdminCatalog, AdminHttpConfig, AdminPlatform, admin_router};
use broker_test_support::{
    backend::Backend,
    control::{Fixture, LOCAL_AUDIENCE, password_engine, subject},
    minio::Minio,
    server::Server,
};
use serde_json::Value;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

const PROJECT: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";

async fn status(f: &Fixture, catalog: AdminCatalog) -> Value {
    let n = |v| NonZeroUsize::new(v).unwrap();
    let api = admin_router(
        f.control.clone(),
        password_engine().await,
        AdminHttpConfig {
            request_timeout: Duration::from_secs(20),
            body_bytes: n(65536),
            response_json_bytes: n(65536),
            local_audience: Some(LOCAL_AUDIENCE.into()),
            local_scopes: Vec::new(),
            cookie: None,
            provider_command: "graphit login".into(),
            configuration_yaml: "server: {}".into(),
            routes: Arc::new(
                AdminGrantRoutes::new(["primary".to_owned()], "primary".into()).unwrap(),
            ),
            service_credential_audience: LOCAL_AUDIENCE.into(),
            service_credential_max_ttl: Duration::from_secs(86400),
            platform: AdminPlatform {
                catalog: Some(catalog),
                ..Default::default()
            },
            indexing: None,
            mesh: None,
        },
    )
    .unwrap();
    let server = Server::start(api).await;
    let reply = reqwest::Client::new()
        .get(format!("http://{}/admin/api/v1/status", server.address))
        .bearer_auth("gb_at_alice")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), reqwest::StatusCode::OK);
    reply.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "owned MinIO STS/S3 (minio and mc on PATH, or BROKER_TEST_MINIO_IMAGE)"]
async fn the_storage_card_reads_through_the_role_and_names_a_refusal() {
    let f = Fixture::new(Backend::Sqlite).await;
    f.user("alice", "human", &["platform"]).await;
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
    let minio = Minio::start().await;
    minio.seed_project(PROJECT, "orders");
    minio.policy("catalog-role", &Minio::role_reads(&minio.bucket));
    minio.user("catalog-broker", "catalog-broker-secret", "catalog-role");
    minio.policy("blind-role", &Minio::role_reads("another-bucket"));
    minio.user("blind-broker", "blind-broker-secret", "blind-role");
    let catalog = |key: &str, secret: &str| AdminCatalog {
        reader: minio.catalog(key, secret, None),
        routes: vec!["primary".into()],
    };

    // The Broker's identity only assumes the role; the role reads the bucket.
    let body = status(&f, catalog("catalog-broker", "catalog-broker-secret")).await;
    assert_eq!(body["storage"]["status"], "ok", "{body}");
    assert_eq!(body["storage"]["error"], Value::Null);
    assert_eq!(body["storage"]["default_route"], "primary");
    assert_eq!(body["counts"]["projects"], 1);
    assert_eq!(body["counts"]["artifacts"], 1);

    // The role cannot read: the card fails and says the read was refused.
    let body = status(&f, catalog("blind-broker", "blind-broker-secret")).await;
    assert_eq!(body["storage"]["status"], "error", "{body}");
    assert_eq!(body["storage"]["error"], "forbidden");
    assert_eq!(body["storage"]["stage"], "read");
    assert_eq!(body["storage"]["routes"][0], "primary");
    assert_eq!(body["counts"]["projects"], Value::Null);
}
