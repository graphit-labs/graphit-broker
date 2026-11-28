//! The Broker's HTTP routes over one shared [`broker_control::Control`].
mod http;
mod rerank;
pub use rerank::{
    RerankConfigurationError, RerankHttpConfig, disabled_rerank_router, rerank_router,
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
pub use instruction_overrides::{InstructionHttpConfig, instruction_overrides_router};
mod admin;
pub use admin::{AdminCookieHttpConfig, AdminHttpConfig, admin_cookie_header, admin_router};
mod admin_upstream_login;
pub use admin_upstream_login::{
    AdminUpstreamLoginHttpConfig, OidcUpstreamLoginHttpConfig, SqliteOidcUpstreamLoginHttpConfig,
    UpstreamLoginHttpConfig, sqlite_oidc_upstream_login_router, sqlite_upstream_login_router,
    upstream_login_flow_cookie, upstream_login_flow_cookie_name, upstream_login_router,
};
mod admin_local_login;
pub use admin_local_login::{AdminLocalLoginHttpConfig, admin_local_login_router};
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
pub use project_authorization::{
    BrokerProjectAuthorizationHttpConfig, ProjectAuthorizationHttpConfigurationError,
    broker_project_authorization_router,
};

mod hub_catalog;
pub use hub_catalog::{HubAccessHttpConfigurationError, HubCatalogHttpConfig, hub_catalog_router};
