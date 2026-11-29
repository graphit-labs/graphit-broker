//! The PostgreSQL and SQLite databases the server opens from its configuration, each with
//! the [`Control`] over it.
use crate::{
    Control, ControlError, FlowLimits, PostgresConfig, SqliteControlConfig, SqliteControlError,
    config::PoolConfig, db::Db,
};
use broker_security::CredentialDigester;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// The deadline of a call budgeted `budget`, never later than the caller's own.
fn bounded(caller: Instant, budget: Duration) -> Option<Instant> {
    let now = Instant::now();
    (caller > now).then(|| caller.min(now.checked_add(budget).unwrap_or(caller)))
}

pub struct PostgresControlStore {
    db: Db,
    digester: Arc<CredentialDigester>,
    budgets: PoolConfig,
    limits: FlowLimits,
}
broker_security::redacted!(PostgresControlStore);
impl PostgresControlStore {
    pub async fn open(
        config: PostgresConfig,
        digester: CredentialDigester,
        deadline: Instant,
    ) -> Result<Self, ControlError> {
        let deadline =
            bounded(deadline, config.pool.startup_timeout).ok_or(ControlError::Deadline)?;
        Ok(Self {
            db: Db::postgres(&config, deadline).await?,
            digester: Arc::new(digester),
            budgets: config.pool,
            limits: config.flows,
        })
    }
    pub fn db(&self) -> &Db {
        &self.db
    }
    /// Authentication and authorization over this database, trusting `native` JWT keys.
    pub fn control(&self, native: Option<Arc<crate::BrokerAccessVerifier>>) -> Control {
        Control::new(
            self.db.clone(),
            self.digester.clone(),
            native,
            self.budgets.operation_timeout,
        )
        .with_flows(self.limits)
    }
    /// Stops new work and closes the pool, waiting for current owners.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), ControlError> {
        let deadline = bounded(deadline, self.budgets.shutdown_timeout).unwrap_or(deadline);
        self.db.close(deadline).await.map_err(ControlError::from)
    }
}

/// One private SQLite file.
pub struct SqliteControlStore {
    db: Db,
    digester: Arc<CredentialDigester>,
    operation: Duration,
    shutdown: Duration,
    limits: FlowLimits,
}
broker_security::redacted!(SqliteControlStore);
impl SqliteControlStore {
    pub async fn open(
        config: SqliteControlConfig,
        digester: CredentialDigester,
        caller: Instant,
    ) -> Result<Self, SqliteControlError> {
        let deadline = bounded(caller, config.startup).ok_or(SqliteControlError::Deadline)?;
        Ok(Self {
            db: Db::sqlite(&config.path, deadline).await?,
            digester: Arc::new(digester),
            operation: config.operation,
            shutdown: config.shutdown,
            limits: config.flows,
        })
    }
    pub fn db(&self) -> &Db {
        &self.db
    }
    /// Authentication and authorization over this database, trusting `native` JWT keys.
    pub fn control(&self, native: Option<Arc<crate::BrokerAccessVerifier>>) -> Control {
        Control::new(
            self.db.clone(),
            self.digester.clone(),
            native,
            self.operation,
        )
        .with_flows(self.limits)
    }
    /// Stops new work and closes the file, waiting for the current owner.
    pub async fn shutdown(&self, caller: Instant) -> Result<(), SqliteControlError> {
        let deadline = bounded(caller, self.shutdown).unwrap_or(caller);
        self.db
            .close(deadline)
            .await
            .map_err(SqliteControlError::from)
    }
}
