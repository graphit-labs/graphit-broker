//! The Broker's HTTP routes over one shared [`broker_control::Control`]. The server mounts
//! [`app`]; the per-group routers stay public for tests that serve one group.
mod ai_keys;
mod app;
pub use app::{AdminHttp, HttpConfig, OidcHttp, PresenceHttp, StorageHttp, UsageHttp, app};
mod http;
mod rerank;
pub use rerank::{RerankHttpConfig, disabled_rerank_router, rerank_router};
mod embeddings;
pub use embeddings::{EmbeddingsHttpConfig, disabled_embeddings_router, embeddings_router};
mod stored_document;
pub use stored_document::DocumentHttpConfig;
mod instruction_overrides;
pub use instruction_overrides::instruction_overrides_router;
mod required_artifacts;
pub use required_artifacts::required_artifacts_router;
mod usage;
pub use usage::{UsageHttpConfig, usage_router};
mod admin;
pub use admin::{
    AdminCatalog, AdminCookieHttpConfig, AdminHttpConfig, AdminMesh, AdminPlatform,
    admin_cookie_header, admin_router,
};
mod admin_upstream_login;
pub use admin_upstream_login::{
    AdminUpstreamLoginHttpConfig, OidcUpstreamLoginHttpConfig, UpstreamLoginHttpConfig,
    upstream_login_flow_cookie, upstream_login_flow_cookie_name, upstream_login_router,
};
mod admin_local_login;
pub use admin_local_login::{AdminLocalLoginHttpConfig, admin_local_login_router};
mod oauth_registration;
pub use oauth_registration::{OidcRegistrationHttpConfig, oidc_registration_router};
mod oauth_browser;
mod oauth_response;
pub use oauth_browser::{OidcBrowserHttpConfig, oidc_browser_router};
mod oauth_end_session;
mod oauth_form;
mod oauth_introspection;
mod oauth_revocation;
pub use oauth_end_session::{OidcEndSessionHttpConfig, oidc_end_session_router};
pub use oauth_introspection::{OidcIntrospectionHttpConfig, oidc_introspection_router};
mod oauth_userinfo;
pub use oauth_revocation::{OidcRevocationHttpConfig, oidc_revocation_router};
pub use oauth_userinfo::{OidcUserInfoHttpConfig, oidc_userinfo_router};
mod oauth_device;
mod oauth_token;
pub use oauth_device::{OidcDeviceHttpConfig, oidc_device_router};
mod realtime;
pub use oauth_token::{OidcTokenHttpConfig, oidc_token_router};
pub use realtime::{RealtimeHttpConfig, realtime_router};
mod realtime_hub;
pub use realtime_hub::{
    RealtimeHub, RealtimeHubError, RealtimeHubInstance, RealtimeHubReplay, RealtimeHubSignalError,
    RealtimeProjectSubscription, RealtimePublisherHandle,
};
mod inventory;
pub use inventory::{InventoryPublishConfig, inventory_router};
mod storage_credentials;
pub use storage_credentials::{StorageCredentialsHttpConfig, storage_credentials_router};
mod project_authorization;
pub use project_authorization::{
    BrokerProjectAuthorizationHttpConfig, broker_project_authorization_router,
};

mod identity;
pub use ai_keys::{AiKeysHttpConfig, USER_TOKEN, ai_keys_router};
pub use identity::{IdentityHttpConfig, identity_router};
mod mesh;
pub use mesh::{HubMeshCatalog, MeshHttp, MeshHttpConfig, mesh_router};
mod hub_catalog;
pub use hub_catalog::{HubCatalogHttpConfig, hub_catalog_router};

mod indexing;
pub use indexing::{IndexingHttpConfig, PeerAddr, indexing_router};
