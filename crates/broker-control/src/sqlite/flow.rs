type Result<T> = std::result::Result<T, SqliteControlError>;
mod oidc_access_snapshot;
mod oidc_userinfo;
pub use oidc_userinfo::SqliteOidcUserInfo;
mod oidc_end_session;
mod oidc_introspection;
mod oidc_revocation;
pub use oidc_end_session::SqliteOidcEndSession;
pub use oidc_introspection::SqliteOidcIntrospection;
pub use oidc_revocation::SqliteOidcRevocation;
mod device;
pub use device::SqliteDeviceAuthorizations;
mod embedding_cache;
pub use embedding_cache::SqliteEmbeddingCache;
mod oidc_authorization;
mod oidc_refresh;
mod oidc_token_exchange;
mod oidc_tokens;
pub use oidc_authorization::SqliteOidcAuthorizationService;
pub use oidc_refresh::SqliteOidcRefresh;
pub use oidc_token_exchange::SqliteOidcTokenExchange;
mod oidc_registration;
use super::{SqliteControlConfig, SqliteControlError, executor::Executor};
use crate::{FlowLimits, db::Db};
use broker_security::CredentialDigester;
pub use oidc_registration::SqliteOidcRegistrationService;
use std::{fmt, sync::Arc, time::Instant};

/// One physical SQLite connection. Callers authenticate/authorize all journeys;
/// stored login continuation metadata is never an authorization capability.
pub struct SqliteControlStore {
    executor: Executor,
    db: Db,
    digester: Arc<CredentialDigester>,
    limits: FlowLimits,
}
impl fmt::Debug for SqliteControlStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SqliteControlStore([REDACTED])")
    }
}
impl SqliteControlStore {
    pub async fn open(
        config: SqliteControlConfig,
        digester: CredentialDigester,
        caller: Instant,
    ) -> Result<Self> {
        let limits = config.flows;
        let executor = Executor::open(config, caller).await?;
        Ok(Self {
            db: Db::Sqlite(executor.lite.clone()),
            executor,
            digester: Arc::new(digester),
            limits,
        })
    }
    /// The database layer over the same SQLite owner.
    pub fn db(&self) -> &Db {
        &self.db
    }
    /// Authentication and authorization over this store, trusting `native` JWT keys.
    pub fn control(&self, native: Option<Arc<crate::BrokerAccessVerifier>>) -> crate::Control {
        crate::Control::new(
            self.db.clone(),
            self.digester.clone(),
            native,
            self.executor.operation(),
        )
        .with_flows(self.limits)
    }
    pub fn shutdown(
        &self,
        caller: Instant,
    ) -> impl std::future::Future<Output = Result<()>> + Send + '_ {
        self.executor.shutdown(caller)
    }
}
