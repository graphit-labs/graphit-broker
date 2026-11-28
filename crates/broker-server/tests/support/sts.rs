//! A loopback STS AssumeRole endpoint, so credential issuance runs without a cloud account.
//! It answers every POST with one fixed session; S3 itself is out of scope here.
#![allow(dead_code, reason = "suites configure the route through YAML or JSON")]
use axum::{
    Router,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use std::net::SocketAddr;

const RESPONSE: &str = r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIAFIXTURE</AccessKeyId>
      <SecretAccessKey>fixture-secret</SecretAccessKey>
      <SessionToken>fixture-session-token</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <AssumedRoleId>AROAFIXTURE:graphit-broker</AssumedRoleId>
      <Arn>arn:aws:sts::123456789012:assumed-role/native-storage/graphit-broker</Arn>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata>
</AssumeRoleResponse>"#;

pub struct Sts {
    pub endpoint: String,
    server: tokio::task::JoinHandle<()>,
}
impl Sts {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        // Object reads (the Hub catalog) see an empty bucket.
        let app = Router::new()
            .route(
                "/",
                post(|| async { ([(header::CONTENT_TYPE, "text/xml")], RESPONSE).into_response() }),
            )
            .fallback(|| async { StatusCode::NOT_FOUND });
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { endpoint, server }
    }
    /// Point a JSON route at this endpoint with a static caller key.
    pub fn route(&self, route: &mut serde_json::Value) {
        route["endpoint"] = self.endpoint.clone().into();
        route["sts_endpoint"] = self.endpoint.clone().into();
        route["allow_loopback_http"] = true.into();
        route["access_key_id"] = "fixture-caller".into();
        route["secret_access_key"] = "fixture-caller-secret".into();
    }
    /// The YAML route lines that send issuance to this endpoint with a static caller key.
    pub fn route_yaml(&self) -> String {
        format!(
            "      endpoint: {0}\n      sts_endpoint: {0}\n      allow_loopback_http: true\n      access_key_id: fixture-caller\n      secret_access_key: fixture-caller-secret\n",
            self.endpoint
        )
    }
}
impl Drop for Sts {
    fn drop(&mut self) {
        self.server.abort();
    }
}
