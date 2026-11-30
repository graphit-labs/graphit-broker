use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

/// Public configuration only. No signing owner, private key, SQL handle or request input is retained.
pub(crate) struct Discovery {
    openid: Value,
    pub device_authorization_endpoint: Option<String>,
}

impl Discovery {
    pub fn new(
        issuer: &str,
        audience: &str,
        client_id: &str,
        redirect_path: &str,
        resources: &[String],
        dynamic_registration: bool,
    ) -> Self {
        let base = issuer.trim_end_matches('/');
        let mut openid = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "introspection_endpoint": format!("{base}/oauth/introspect"),
            "introspection_endpoint_auth_methods_supported": ["Bearer"],
            "userinfo_endpoint": format!("{base}/oauth/userinfo"),
            "end_session_endpoint": format!("{base}/oauth/end-session"),
            "revocation_endpoint": format!("{base}/oauth/revoke"),
            "revocation_endpoint_auth_methods_supported": ["none"],
            "jwks_uri": format!("{base}/v1/oidc/keys"),
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "response_types_supported": ["code"],
            "response_modes_supported": ["query", "fragment", "form_post"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "graphit": {
                "client_id": client_id,
                "audience": audience,
                "redirect_path": redirect_path,
                "resources": resources,
                "services": {"storage": false},
            },
        });
        if dynamic_registration {
            openid["registration_endpoint"] = json!(format!("{base}/oauth/register"));
        }
        Self {
            openid,
            device_authorization_endpoint: None,
        }
    }

    pub(crate) fn embeddings(&mut self, config: &broker_presence::EmbeddingsHttpConfig) {
        self.openid["graphit"]["services"]["embeddings"] = json!({
            "model": config.model,
            "space_id": config.space_id(),
            "dimensions": config.dimensions.get(),
            "max_batch": config.max_batch.get(),
            "max_input_bytes": config.max_input_bytes.get(),
        });
    }

    pub(crate) fn rerank(&mut self, config: &broker_presence::RerankHttpConfig) {
        self.openid["graphit"]["services"]["rerank"] = json!({
            "model": config.model,
            "max_documents": config.max_documents.get(),
        });
    }

    pub(crate) fn storage(&mut self, enabled: bool) {
        self.openid["graphit"]["services"]["storage"] = json!(enabled);
    }

    pub fn router(mut self) -> Router {
        if let Some(uri) = self.device_authorization_endpoint {
            self.openid["device_authorization_endpoint"] = json!(uri);
            self.openid["grant_types_supported"]
                .as_array_mut()
                .expect("constant grant list")
                .push(json!(broker_control::DEVICE_GRANT_TYPE));
        }
        // The same document answers OpenID discovery and OAuth authorization server metadata
        // (RFC 8414), which MCP clients such as web connectors look up first.
        let document = get(move || {
            let document = self.openid.clone();
            async move { Json(document) }
        });
        Router::new()
            .route("/.well-known/openid-configuration", document.clone())
            .route("/.well-known/oauth-authorization-server", document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn document(discovery: Discovery) -> Value {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, discovery.router()).await.unwrap();
        });
        let response = reqwest::get(format!("http://{address}/.well-known/openid-configuration"))
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let document = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        server.abort();
        document
    }

    #[tokio::test]
    async fn the_graphit_member_carries_the_client_settings_and_enabled_services() {
        let mut discovery = Discovery::new(
            "https://broker.example",
            "broker-api",
            "graphit-code",
            "/callback",
            &["https://mcp.example/mcp".into()],
            false,
        );
        let plain = document(Discovery::new(
            "https://broker.example",
            "broker-api",
            "graphit-code",
            "/callback",
            &[],
            false,
        ))
        .await;
        assert_eq!(
            plain["graphit"],
            json!({"client_id":"graphit-code","audience":"broker-api","redirect_path":"/callback",
                "resources":[],"services":{"storage":false}})
        );
        discovery.storage(true);
        let document = document(discovery).await;
        assert_eq!(document["issuer"], "https://broker.example");
        assert_eq!(
            document["scopes_supported"],
            json!(["openid", "profile", "email", "offline_access"])
        );
        assert_eq!(
            document["graphit"],
            json!({"client_id":"graphit-code","audience":"broker-api","redirect_path":"/callback",
                "resources":["https://mcp.example/mcp"],"services":{"storage":true}})
        );
    }

    #[tokio::test]
    async fn oauth_authorization_server_metadata_matches_openid_discovery() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let discovery = Discovery::new(
            "https://broker.example",
            "broker-api",
            "graphit-code",
            "/callback",
            &["https://mcp.example/mcp".into()],
            true,
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, discovery.router()).await.unwrap();
        });
        let mut documents = Vec::new();
        for path in ["openid-configuration", "oauth-authorization-server"] {
            let response = reqwest::get(format!("http://{address}/.well-known/{path}"))
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK, "{path}");
            documents
                .push(serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap());
        }
        server.abort();
        assert_eq!(documents[0], documents[1]);
        assert_eq!(
            documents[1]["registration_endpoint"],
            "https://broker.example/oauth/register"
        );
        assert_eq!(
            documents[1]["code_challenge_methods_supported"],
            json!(["S256"])
        );
    }

    #[tokio::test]
    async fn model_services_advertise_their_identity_and_limits() {
        use std::num::NonZeroUsize;
        let n = |value| NonZeroUsize::new(value).unwrap();
        let embeddings = broker_presence::EmbeddingsHttpConfig {
            model: "embeddinggemma-2".into(),
            model_revision: "r1".into(),
            recipe: "gemma-retrieval".into(),
            dimensions: n(768),
            max_batch: n(64),
            max_input_bytes: n(8192),
            request_body_bytes: n(1),
            response_body_bytes: n(1),
            request_timeout: std::time::Duration::from_secs(1),
            local_audience: "broker-api".into(),
            required_scopes: Vec::new(),
            cache_limits: broker_control::EmbeddingCacheLimits {
                dimensions: n(768),
                max_entries: n(64),
                vector_json_bytes: n(1),
                metadata_bytes: n(1),
            },
        };
        let rerank = broker_presence::RerankHttpConfig {
            model: "bge-reranker-v2-m3".into(),
            model_revision: "r1".into(),
            recipe: "rerank".into(),
            max_documents: n(100),
            max_document_bytes: n(1),
            request_body_bytes: n(1),
            response_body_bytes: n(1),
            request_timeout: std::time::Duration::from_secs(1),
            local_audience: "broker-api".into(),
            required_scopes: Vec::new(),
            cache_ttl: std::time::Duration::from_secs(1),
            cache_entries: 1,
        };
        let mut discovery = Discovery::new(
            "https://broker.example",
            "broker-api",
            "graphit-code",
            "/callback",
            &[],
            false,
        );
        discovery.embeddings(&embeddings);
        discovery.rerank(&rerank);
        assert_eq!(
            document(discovery).await["graphit"]["services"],
            json!({
                "storage": false,
                "embeddings": {"model": "embeddinggemma-2",
                    "space_id": "9764a330bf9106bd5ac7911874dad4430bd01fbdc24914a76757ff61bf9abae3",
                    "dimensions": 768, "max_batch": 64, "max_input_bytes": 8192},
                "rerank": {"model": "bge-reranker-v2-m3", "max_documents": 100},
            })
        );
    }
}
