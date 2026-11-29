//! The credential route as the server mounts it, over a [`Control`] trusting `verifier`.
use axum::Router;
use broker_control::{BrokerAccessVerifier, Control};
use broker_presence::{
    StorageCredentialsHttpConfig, StorageCredentialsHttpConfigError, storage_credentials_router,
};
use broker_storage::StorageCredentialsService;
use std::sync::Arc;

pub fn router(
    control: &Control,
    verifier: Arc<BrokerAccessVerifier>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: StorageCredentialsHttpConfig,
) -> Result<Router, StorageCredentialsHttpConfigError> {
    storage_credentials_router(
        Arc::new(control.clone().with_native(verifier)),
        issuer,
        config,
    )
}
