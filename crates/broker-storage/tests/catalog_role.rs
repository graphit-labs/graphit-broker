//! The Hub catalog reads with sessions of the route's role, never with the Broker's own
//! identity, which needs nothing but AssumeRole.
use broker_storage::{FaultKind, FaultStage, HubCatalogError, StorageFault};
use broker_test_support::minio::{CATALOG_PREFIX, Minio};
use object_store::{ObjectStore, aws::AmazonS3Builder, path::Path};

const PROJECT: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";

fn fault(error: HubCatalogError) -> (FaultKind, FaultStage) {
    match error {
        HubCatalogError::Storage(StorageFault { kind, stage, .. }) => (kind, stage),
        other => panic!("storage fault expected, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "owned MinIO STS/S3 (minio and mc on PATH, or BROKER_TEST_MINIO_IMAGE)"]
async fn the_catalog_reads_through_the_route_role_and_says_why_it_cannot() {
    let minio = Minio::start().await;
    minio.seed_project(PROJECT, "orders");
    minio.policy("catalog-role", &Minio::role_reads(&minio.bucket));
    minio.user("catalog-broker", "catalog-broker-secret", "catalog-role");

    // The base identity cannot read the bucket itself, as in production.
    let direct = AmazonS3Builder::new()
        .with_bucket_name(&minio.bucket)
        .with_region("us-east-1")
        .with_endpoint(&minio.endpoint)
        .with_allow_http(true)
        .with_access_key_id("catalog-broker")
        .with_secret_access_key("catalog-broker-secret")
        .build()
        .unwrap();
    let denied = direct
        .list_with_delimiter(Some(&Path::from(CATALOG_PREFIX)))
        .await
        .unwrap_err();
    assert!(
        format!("{denied:?}").contains("<Code>AccessDenied</Code>"),
        "{denied:?}"
    );

    // The catalog assumes the role and reads; the session serves every later read.
    let catalog = minio.catalog("catalog-broker", "catalog-broker-secret", None);
    let routes = vec!["primary".to_owned()];
    for _ in 0..2 {
        let projects = catalog.directory(&routes, 10).await.unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(
            (projects[0].id.as_str(), projects[0].name.as_str()),
            (PROJECT, "orders")
        );
    }
    assert_eq!(
        catalog.active("primary", PROJECT).await.unwrap().as_deref(),
        Some("orders")
    );
    assert_eq!(
        catalog
            .count_artifacts("primary", &[PROJECT.to_owned()], 10)
            .await
            .unwrap(),
        1
    );

    // A role that cannot read this bucket: the session is granted, the read is refused.
    minio.policy("blind-role", &Minio::role_reads("another-bucket"));
    minio.user("blind-broker", "blind-broker-secret", "blind-role");
    let blind = minio.catalog("blind-broker", "blind-broker-secret", None);
    assert_eq!(
        fault(blind.directory(&routes, 10).await.unwrap_err()),
        (FaultKind::Forbidden, FaultStage::Read)
    );

    // A base identity STS does not accept: MinIO answers AccessDenied where AWS answers
    // SignatureDoesNotMatch or InvalidClientTokenId (credentials; see the unit tests).
    for (key, secret) in [
        ("catalog-broker", "not-the-secret"),
        ("nobody", "nobody-secret"),
    ] {
        let wrong = minio.catalog(key, secret, None);
        assert_eq!(
            fault(wrong.directory(&routes, 10).await.unwrap_err()),
            (FaultKind::Forbidden, FaultStage::AssumeRole)
        );
    }

    // An STS endpoint nothing answers on.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let unreachable = minio.catalog("catalog-broker", "catalog-broker-secret", Some(&address));
    assert_eq!(
        fault(unreachable.directory(&routes, 10).await.unwrap_err()),
        (FaultKind::Network, FaultStage::AssumeRole)
    );
}
