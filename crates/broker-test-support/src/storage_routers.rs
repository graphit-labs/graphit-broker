//! The credential route as the server mounts it, over one store's [`Control`].
use axum::Router;
use broker_control::{BrokerAccessVerifier, PostgresControlStore, SqliteControlStore};
use broker_presence::{
    StorageCredentialsHttpConfig, StorageCredentialsHttpConfigError, storage_credentials_router,
};
use broker_storage::StorageCredentialsService;
use std::sync::Arc;

type Routed = Result<Router, StorageCredentialsHttpConfigError>;

pub fn postgres(
    store: Arc<PostgresControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: StorageCredentialsHttpConfig,
) -> Routed {
    storage_credentials_router(Arc::new(store.control(Some(verifier))), issuer, config)
}
pub fn sqlite(
    store: Arc<SqliteControlStore>,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: StorageCredentialsHttpConfig,
) -> Routed {
    storage_credentials_router(Arc::new(store.control(Some(verifier))), issuer, config)
}
