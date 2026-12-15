//! Server-owned storage credentials derived from actual SQL storage admission.
mod aws;
mod fault;
pub use fault::{FaultKind, FaultStage, StorageFault};
mod issued;
pub use aws::{
    AwsCredentialSource, AwsEndpointTransport, AwsStorageIssuer, AwsStorageRoute,
    AwsStorageRouteConfig, PrivateStaticCredentials,
};
pub use issued::{IssuedStorageCredentials, StorageIssueError};
mod service;
pub use service::StorageCredentialsService;

mod hub_catalog;
pub use hub_catalog::{
    HubCatalogError, HubCatalogPage, HubCatalogProject, HubCatalogQuery, HubCatalogReader,
};
