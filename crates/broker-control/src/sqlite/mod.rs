//! Private file-backed SQLite persistence. Metadata grants no authority.
mod config;
mod error;
mod executor;
mod flow;

pub use config::SqliteControlConfig;
pub use error::SqliteControlError;
pub use flow::{
    SqliteAdminBrokerSessions, SqliteAdminCookieSessions, SqliteAdminGrants,
    SqliteAdminLocalBearerSessions, SqliteAdminRbac, SqliteAdminReads, SqliteAdminSessions,
    SqliteAdminUpstreamSessions, SqliteAdminUsers, SqliteAdmittedLocalPasswords,
    SqliteControlStore, SqliteDeviceAuthorizations, SqliteEmbeddingCache,
    SqliteLocalAdminCookieSessions, SqliteLocalAdminReads, SqliteLocalAuthService,
    SqliteLocalIdentities, SqliteLocalPasswordVerifier, SqliteModelAdmissions,
    SqliteOidcAuthorizationService, SqliteOidcEndSession, SqliteOidcIntrospection,
    SqliteOidcRefresh, SqliteOidcRegistrationService, SqliteOidcRevocation,
    SqliteOidcTokenExchange, SqliteOidcUserInfo, SqliteUpstreamLogins,
};

type Result<T> = std::result::Result<T, SqliteControlError>;
