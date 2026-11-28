mod embedding_cache;
pub use embedding_cache::PostgresEmbeddingCache;
mod oidc_registration;
pub use oidc_registration::PostgresOidcRegistrationService;
pub(crate) mod oidc_access_snapshot;
pub(crate) mod oidc_authorization;
mod oidc_end_session;
mod oidc_introspection;
pub(crate) mod oidc_principal;
pub(crate) mod oidc_refresh;
mod oidc_revocation;
pub use oidc_end_session::PostgresOidcEndSession;
pub use oidc_introspection::PostgresOidcIntrospection;
mod oidc_userinfo;
pub use oidc_revocation::PostgresOidcRevocation;
pub use oidc_userinfo::PostgresOidcUserInfo;
pub(crate) mod oidc_token_exchange;
pub(crate) mod oidc_tokens;
pub use oidc_authorization::PostgresOidcAuthorizationService;
pub use oidc_refresh::PostgresOidcRefresh;
pub use oidc_token_exchange::PostgresOidcTokenExchange;
mod oidc_access_grant;
pub use oidc_access_grant::PostgresOidcAccessGrants;

use crate::{ControlError, FlowLimits, PostgresConfig, config::PoolConfig, db::Db};
use broker_security::CredentialDigester;
use sqlx_core::pool::PoolConnection;
use sqlx_postgres::{PgConnection, PgPool, Postgres};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

/// A failed or cancelled transaction cannot return its connection for another caller.
struct ConnectionGuard(Option<PoolConnection<Postgres>>);
impl ConnectionGuard {
    fn connection(&mut self) -> Result<&mut PgConnection, ControlError> {
        self.0.as_deref_mut().ok_or(ControlError::Storage)
    }
    fn confirmed(&mut self) {
        drop(self.0.take());
    }
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(connection) = self.0.as_mut() {
            connection.close_on_drop();
        }
    }
}
pub struct PostgresControlStore {
    /// The pool behind `db`, for flows not yet ported to the database layer.
    pool: PgPool,
    db: Db,
    digester: Arc<CredentialDigester>,
    budgets: PoolConfig,
    limits: FlowLimits,
}
impl fmt::Debug for PostgresControlStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PostgresControlStore([REDACTED])")
    }
}
fn bounded_deadline(caller: Instant, budget: std::time::Duration) -> Result<Instant, ControlError> {
    let now = Instant::now();
    if caller <= now {
        return Err(ControlError::Deadline);
    }
    Ok(caller.min(now.checked_add(budget).ok_or(ControlError::Configuration)?))
}
fn storage_error(error: sqlx_core::error::Error) -> ControlError {
    match error {
        sqlx_core::error::Error::PoolClosed => ControlError::Closed,
        sqlx_core::error::Error::PoolTimedOut => ControlError::Deadline,
        _ => ControlError::Storage,
    }
}
fn timeout_error(commit_started: &AtomicBool) -> ControlError {
    if commit_started.load(Ordering::Relaxed) {
        ControlError::OutcomeUncertain
    } else {
        ControlError::Deadline
    }
}
impl PostgresControlStore {
    pub async fn open(
        config: PostgresConfig,
        digester: CredentialDigester,
        deadline: Instant,
    ) -> Result<Self, ControlError> {
        let deadline = bounded_deadline(deadline, config.pool.startup_timeout)?;
        let db = Db::postgres(&config, deadline).await?;
        let Db::Postgres(pool) = &db else {
            return Err(ControlError::Configuration);
        };
        Ok(Self {
            pool: pool.clone(),
            db,
            digester: Arc::new(digester),
            budgets: config.pool,
            limits: config.flows,
        })
    }
    /// The database layer over the same pool.
    pub fn db(&self) -> &Db {
        &self.db
    }
    /// Authentication and authorization over this store, trusting `native` JWT keys.
    pub fn control(&self, native: Option<Arc<crate::BrokerAccessVerifier>>) -> crate::Control {
        crate::Control::new(
            self.db.clone(),
            self.digester.clone(),
            native,
            self.budgets.operation_timeout,
        )
        .with_flows(self.limits)
    }

    /// Close admission immediately. Keys remain owned until the store itself is dropped.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), ControlError> {
        // Constructing close stops admission. Keep its owner until the physical
        // pool drain completes, even when the original deadline has expired.
        let close = self.pool.close();
        tokio::pin!(close);
        let deadline = match bounded_deadline(deadline, self.budgets.shutdown_timeout) {
            Ok(deadline) => deadline,
            Err(error) => {
                close.await;
                return Err(error);
            }
        };
        match tokio::time::timeout_at(deadline.into(), &mut close).await {
            Ok(()) => Ok(()),
            Err(_) => {
                close.await;
                Err(ControlError::Deadline)
            }
        }
    }
}

mod device;
pub use device::PostgresDeviceAuthorizations;
