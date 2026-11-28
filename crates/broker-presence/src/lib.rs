//! Authenticated instance inventory HTTP routing for the Rust Broker server.
//! The router owns no separate runtime or SQL pool. Supply the shared store,
//! explicit audience/scopes, useful byte limits and a positive request timeout.
mod http;
mod rerank;
pub use rerank::{
    RerankConfigurationError, RerankHttpConfig, disabled_rerank_router, postgres_rerank_router,
    sqlite_rerank_router,
};
mod local_model;
pub use local_model::{LocalEmbeddingConfig, LocalRerankConfig};
mod rerank_backend;
pub use rerank_backend::{RemoteRerankConfig, RerankBackend, RerankBackendError, RerankResult};
mod embeddings;
pub use embeddings::{
    EmbeddingBackend, EmbeddingsError, EmbeddingsHttpConfig, RemoteEmbeddingsConfig,
    disabled_embeddings_router, postgres_embeddings_router, sqlite_embeddings_router,
};
mod instruction_overrides;
pub use instruction_overrides::{
    InstructionHttpConfig, InstructionStore, instruction_overrides_router,
};
mod admin_cookie;
mod admin_upstream_login;
pub use admin_cookie::{AdminCookieHttpConfig, admin_cookie_header};
pub use admin_upstream_login::{
    AdminUpstreamLoginHttpConfig, OidcUpstreamLoginHttpConfig, SqliteOidcUpstreamLoginHttpConfig,
    UpstreamLoginHttpConfig, sqlite_oidc_upstream_login_router, sqlite_upstream_login_router,
    upstream_login_flow_cookie, upstream_login_flow_cookie_name, upstream_login_router,
};
mod admin_local_login;
mod local_login;
mod sqlite_local_login;
pub use admin_local_login::{
    AdminLocalLoginHttpConfig, admin_local_login_router,
    sqlite_admin_local_login_router_with_upstream,
};
pub use local_login::LocalLoginRuntime;
pub use sqlite_local_login::SqliteLocalLoginRuntime;
mod admin_grants;
mod admin_rbac;
mod admin_read;
mod admin_users;
pub use admin_grants::{AdminGrantsHttpConfig, admin_grants_router, sqlite_admin_grants_router};
pub use admin_rbac::{admin_rbac_router, sqlite_admin_rbac_router};
pub use admin_users::{AdminUsersHttpConfig, admin_users_router, sqlite_admin_users_router};
mod admin_session;
pub use admin_read::{AdminReadHttpConfig, admin_read_router, sqlite_admin_read_router};
pub use admin_session::{
    AdminLocalBearerHttpConfig, AdminSessionHttpConfig, admin_session_router_with_cookie,
    sqlite_admin_session_router_with_cookie,
};
mod oauth_registration;
pub use oauth_registration::{
    OidcRegistrationHttpConfig, OidcRegistrationHttpConfigurationError, oidc_registration_router,
    sqlite_oidc_registration_router,
};
mod oauth_browser;
mod oauth_response;
pub use oauth_browser::{
    OidcBrowserHttpConfig, oidc_browser_router, sqlite_local_oidc_browser_router,
    sqlite_oidc_browser_router,
};
mod oauth_end_session;
mod oauth_form;
mod oauth_introspection;
mod oauth_revocation;
pub use oauth_end_session::{
    OidcEndSessionHttpConfig, oidc_end_session_router, sqlite_oidc_end_session_router,
};
pub use oauth_introspection::{
    OidcIntrospectionHttpConfig, oidc_introspection_router, sqlite_oidc_introspection_router,
};
mod oauth_userinfo;
pub use oauth_revocation::{
    OidcRevocationHttpConfig, oidc_revocation_router, sqlite_oidc_revocation_router,
};
pub use oauth_userinfo::{
    OidcUserInfoHttpConfig, oidc_userinfo_router, sqlite_oidc_userinfo_router,
};
mod oauth_device;
mod oauth_token;
pub use oauth_device::{OidcDeviceHttpConfig, oidc_device_router, sqlite_local_oidc_device_router};
mod realtime;
pub use oauth_token::{
    OidcTokenHttpConfig, OidcTokenHttpConfigurationError, oidc_token_router,
    sqlite_local_oidc_token_router, sqlite_oidc_token_router,
};
pub use realtime::{
    RealtimeHttpConfig, RealtimeServerError, RealtimeServerRuntime, realtime_router,
};
mod realtime_hub;
pub use realtime_hub::{
    RealtimeHub, RealtimeHubError, RealtimeHubInstance, RealtimeHubMaintenance, RealtimeHubReplay,
    RealtimeHubSignalError, RealtimeProjectSubscription, RealtimePublisherHandle,
};
mod inventory;
pub use inventory::{
    InventoryHttpConfigurationError, InventoryListConfig, InventoryPublishConfig,
    InventoryReadConfig, inventory_router,
};
mod storage_credentials;
pub use storage_credentials::{
    StorageCredentialsHttpConfig, StorageCredentialsHttpConfigError, storage_credentials_router,
};
mod project_authorization;
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use broker_control::{ControlError, LocalBearerStateError, LocalBearerVerificationError};
use headers::{Authorization, authorization::Bearer};
pub use project_authorization::{
    BrokerProjectAuthorizationHttpConfig, ProjectAuthorizationHttpConfigurationError,
    broker_project_authorization_router,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HttpFailure {
    status: StatusCode,
    code: &'static str,
}
impl HttpFailure {
    const fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }
    const fn unauthenticated() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated")
    }
}
#[derive(Serialize)]
struct ErrorResponse {
    error: ErrorCode,
}
#[derive(Serialize)]
struct ErrorCode {
    code: &'static str,
}
impl IntoResponse for HttpFailure {
    fn into_response(self) -> Response {
        let response = (
            self.status,
            Json(ErrorResponse {
                error: ErrorCode { code: self.code },
            }),
        )
            .into_response();
        match (self.status, self.code) {
            (StatusCode::UNAUTHORIZED, _) => http::challenge(response, "Bearer"),
            (StatusCode::FORBIDDEN, "insufficient_scope") => {
                http::challenge(response, "Bearer error=\"insufficient_scope\"")
            }
            _ => response,
        }
    }
}
fn control_failure(error: ControlError, unavailable: &'static str) -> HttpFailure {
    match error {
        ControlError::Deadline => HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline"),
        ControlError::Closed => HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, "closed"),
        ControlError::OutcomeUncertain => {
            HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, "outcome_uncertain")
        }
        _ => HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, unavailable),
    }
}
fn authentication_failure(error: LocalBearerVerificationError) -> HttpFailure {
    match error {
        LocalBearerVerificationError::Unauthenticated => HttpFailure::unauthenticated(),
        LocalBearerVerificationError::Control(c)
        | LocalBearerVerificationError::State(LocalBearerStateError::Control(c)) => {
            control_failure(c, "authentication_unavailable")
        }
        LocalBearerVerificationError::State(_) => HttpFailure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "authentication_unavailable",
        ),
    }
}
fn bearer(headers: &HeaderMap) -> Result<Authorization<Bearer>, HttpFailure> {
    http::optional_bearer(headers)
        .ok()
        .flatten()
        .ok_or_else(HttpFailure::unauthenticated)
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    #[test]
    fn sdk_bearer_requires_one_authorization_value_and_preserves_token_bytes() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            bearer(&headers).unwrap_err(),
            HttpFailure::unauthenticated()
        );
        for value in ["Basic dTpw", "Bearer"] {
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            assert_eq!(
                bearer(&headers).unwrap_err(),
                HttpFailure::unauthenticated()
            );
        }
        headers.insert(header::AUTHORIZATION, "Bearer gb_at_exact".parse().unwrap());
        assert_eq!(bearer(&headers).unwrap().token(), "gb_at_exact");
        headers.append(
            header::AUTHORIZATION,
            "Bearer gb_sc_second".parse().unwrap(),
        );
        assert_eq!(
            bearer(&headers).unwrap_err(),
            HttpFailure::unauthenticated()
        );
    }
    #[test]
    fn failures_keep_deadline_closed_and_uncertain_codes() {
        assert_eq!(
            control_failure(ControlError::Deadline, "unavailable").status,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            control_failure(ControlError::Closed, "unavailable").code,
            "closed"
        );
        assert_eq!(
            authentication_failure(LocalBearerVerificationError::State(
                LocalBearerStateError::Control(ControlError::OutcomeUncertain)
            ))
            .code,
            "outcome_uncertain"
        );
        assert_eq!(
            serde_json::to_value(ErrorResponse {
                error: ErrorCode {
                    code: "outcome_uncertain"
                }
            })
            .unwrap(),
            serde_json::json!({"error":{"code":"outcome_uncertain"}})
        );
    }
}

mod hub_catalog;
pub use hub_catalog::{HubAccessHttpConfigurationError, HubCatalogHttpConfig, hub_catalog_router};
