//! Focused catalog consumer using the existing HTTP/PostgreSQL fixture.
use super::*;
use broker_storage::{HubCatalogReader, StorageCredentialsService};
async fn routed(
    c: &mut PgConnection,
    id: &str,
    kind: &str,
    principal: &str,
    cap: &str,
    project: &str,
    route: &str,
) {
    grant(c, id, kind, principal, cap, &[project]).await;
    sqlx_core::query::query("UPDATE public.resource_grants SET s3_route=$2 WHERE id=$1")
        .bind(id)
        .bind(route)
        .execute(&mut *c)
        .await
        .unwrap();
}
async fn short_s3_page(request: axum::extract::Request) -> axum::response::Response {
    use axum::response::IntoResponse;
    let query: std::collections::BTreeMap<_, _> =
        form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    if query.get("list-type").map(String::as_str) == Some("2") {
        assert_eq!(query.get("max-keys").map(String::as_str), Some("2"));
        let (id, truncated) = match query.get("start-after").map(String::as_str) {
            None => (A, true),
            Some(marker) if marker == format!("hub-root/v1/projects/{A}/") => (B, false),
            other => panic!("unexpected S3 offset: {other:?}"),
        };
        let token = if truncated {
            "<NextContinuationToken>internal-backend-token</NextContinuationToken>"
        } else {
            ""
        };
        let xml = format!(
            "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>catalog-bucket</Name><Prefix>hub-root/v1/projects/</Prefix><MaxKeys>2</MaxKeys><IsTruncated>{truncated}</IsTruncated>{token}<CommonPrefixes><Prefix>hub-root/v1/projects/{id}/</Prefix></CommonPrefixes></ListBucketResult>"
        );
        return ([("content-type", "application/xml")], xml).into_response();
    }
    let path = request.uri().path();
    let (id, name) = if path.ends_with(&format!("/v1/projects/{A}/hub/metadata/project.json")) {
        (A, "alpha-project")
    } else if path.ends_with(&format!("/v1/projects/{B}/hub/metadata/project.json")) {
        (B, "beta-project")
    } else {
        panic!("unexpected S3 metadata path")
    };
    (
        [
            ("content-type", "application/json"),
            ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
            ("etag", "\"metadata-fixture\""),
        ],
        json!({"v":1,"project":{"id":id,"name":name,"status":"active"}}).to_string(),
    )
        .into_response()
}
#[tokio::test]
#[ignore = "real PostgreSQL Hub authority and controlled paginated S3 HTTP; no vendor account"]
async fn hub_catalog_s3_short_truncated_page_continues_after_prefix_skip() {
    use broker_storage::{
        AwsCredentialSource, AwsEndpointTransport, AwsStorageIssuer, AwsStorageRoute,
        AwsStorageRouteConfig, PrivateStaticCredentials,
    };
    let f = Fixture::new(true).await;
    let mut c = f.connection().await;
    c.execute("CREATE ROLE hub_http_owner LOGIN NOSUPERUSER PASSWORD 'ephemeral-owner'; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION hub_http_owner; GRANT CONNECT,TEMP ON DATABASE postgres TO hub_http_owner").await.unwrap();
    let store = Arc::new(
        PostgresControlStore::open(store_config(&f), support::digester(), deadline())
            .await
            .unwrap(),
    );
    routed(&mut c, "hub", "authenticated", "", "hub", "*", "s3page").await;
    let backend = Server::start(Router::new().fallback(short_s3_page)).await;
    let route = AwsStorageRoute::new(AwsStorageRouteConfig {
        name: "s3page".into(),
        region: "us-east-1".into(),
        bucket: "catalog-bucket".into(),
        base_prefix: "hub-root".into(),
        conditional_delete: false,
        s3_endpoint: Some(format!("http://{}", backend.address)),
        sts_endpoint: None,
        role_arn: "arn:aws:iam::123456789012:role/fixture".into(),
        session_name: "catalog-fixture".into(),
        session_duration: Duration::from_secs(900),
        credential_source: AwsCredentialSource::StaticPair(
            PrivateStaticCredentials::new(
                zeroize::Zeroizing::new("fixture-key".into()),
                zeroize::Zeroizing::new("fixture-secret".into()),
            )
            .unwrap(),
        ),
        endpoint_transport: AwsEndpointTransport::LoopbackHttp,
    })
    .unwrap();
    let service = Arc::new(
        StorageCredentialsService::new(vec![
            AwsStorageIssuer::new(vec![route], Duration::from_secs(4)).unwrap(),
        ])
        .unwrap(),
    );
    let reader = Arc::new(HubCatalogReader::new(service, n(8192)));
    let signer = Signer::new();
    let jwt = format!("Bearer {}", signer.sign(&signer.claims()));
    let server = Server::start(
        broker_presence::hub_catalog_router(
            store.clone(),
            Arc::new(signer.verifier()),
            reader,
            broker_presence::HubCatalogHttpConfig {
                audience: "explicit-audience".into(),
                identity_json_bytes: n(8192),
                grants_json_bytes: n(65536),
                default_route: "s3page".into(),
                query_bytes: n(8192),
                request_timeout: Duration::from_secs(4),
            },
        )
        .unwrap(),
    )
    .await;
    let path = "/v1/hub/catalog/projects";
    let prefix = exchange(
        server.address,
        "GET",
        &format!("{path}?name_prefix=beta&limit=1"),
        &[&jwt],
        None,
    )
    .await;
    assert_eq!(prefix.status, StatusCode::OK);
    assert_eq!(
        prefix.json["projects"],
        json!([{"id":B,"name":"beta-project"}])
    );
    assert!(prefix.json["next_cursor"].is_null());
    let first = exchange(
        server.address,
        "GET",
        &format!("{path}?limit=1"),
        &[&jwt],
        None,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        first.json["projects"],
        json!([{"id":A,"name":"alpha-project"}])
    );
    let cursor = first.json["next_cursor"].as_str().unwrap();
    let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor).unwrap()).unwrap();
    assert!(!decoded.contains("internal-backend-token") && !decoded.contains("beta-project"));
    let second = exchange(
        server.address,
        "GET",
        &format!("{path}?limit=1&cursor={cursor}"),
        &[&jwt],
        None,
    )
    .await;
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(second.json["projects"], prefix.json["projects"]);
    assert!(second.json["next_cursor"].is_null());
    server.stop().await;
    backend.stop().await;
    store.shutdown(deadline()).await.unwrap();
    c.close().await.unwrap();
    f.shutdown().unwrap();
}
