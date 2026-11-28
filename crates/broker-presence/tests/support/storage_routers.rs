//! The credential route as the server mounts it: one composite router per store.
//! Native-only and opaque-only suites derive the other half from their own config.
#![allow(dead_code, reason = "each suite uses the halves it exercises")]
use axum::Router;
use broker_control::{BrokerAccessVerifier, PostgresControlStore, SqliteControlStore};
use broker_presence::{
    BrokerStorageCredentialsHttpConfig, LocalStorageCredentialsHttpConfig,
    StorageCredentialsHttpConfigError, sqlite_storage_credentials_router,
    storage_credentials_router,
};
use broker_storage::StorageCredentialsService;
use std::{num::NonZeroUsize, sync::Arc};

type Routed = Result<Router, StorageCredentialsHttpConfigError>;

pub fn local_twin(
    native: &BrokerStorageCredentialsHttpConfig,
) -> LocalStorageCredentialsHttpConfig {
    LocalStorageCredentialsHttpConfig {
        required_scopes: native.required_scopes.clone(),
        audience: "storage-api".into(),
        identity_json_bytes: NonZeroUsize::new(65536).unwrap(),
        grants_json_bytes: native.grants_json_bytes,
        default_route: native.default_route.clone(),
        body_bytes: native.body_bytes,
        request_timeout: native.request_timeout,
        enabled: native.enabled,
    }
}
pub fn native_twin(
    local: &LocalStorageCredentialsHttpConfig,
) -> BrokerStorageCredentialsHttpConfig {
    BrokerStorageCredentialsHttpConfig {
        required_scopes: local.required_scopes.clone(),
        grants_json_bytes: local.grants_json_bytes,
        default_route: local.default_route.clone(),
        body_bytes: local.body_bytes,
        request_timeout: local.request_timeout,
        enabled: local.enabled,
    }
}
pub fn native(
    store: Arc<PostgresControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: BrokerStorageCredentialsHttpConfig,
) -> Routed {
    let local = local_twin(&config);
    storage_credentials_router(store, verifier, issuer, config, local)
}
pub fn local(
    store: Arc<PostgresControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: LocalStorageCredentialsHttpConfig,
) -> Routed {
    storage_credentials_router(store, verifier, issuer, native_twin(&config), config)
}
pub fn sqlite_native(
    store: Arc<SqliteControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: BrokerStorageCredentialsHttpConfig,
) -> Routed {
    let local = local_twin(&config);
    sqlite_storage_credentials_router(store, verifier, issuer, config, local)
}
pub fn sqlite_local(
    store: Arc<SqliteControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: LocalStorageCredentialsHttpConfig,
) -> Routed {
    sqlite_storage_credentials_router(store, verifier, issuer, native_twin(&config), config)
}
