//! Private file-backed SQLite persistence. Metadata grants no authority.
mod config;
mod error;
mod executor;
mod flow;

pub use config::SqliteControlConfig;
pub use error::SqliteControlError;
pub use flow::{
    SqliteControlStore, SqliteDeviceAuthorizations, SqliteEmbeddingCache,
    SqliteOidcAuthorizationService, SqliteOidcEndSession, SqliteOidcIntrospection,
    SqliteOidcRefresh, SqliteOidcRegistrationService, SqliteOidcRevocation,
    SqliteOidcTokenExchange, SqliteOidcUserInfo,
};

type Result<T> = std::result::Result<T, SqliteControlError>;
