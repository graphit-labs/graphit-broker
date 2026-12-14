//! One database layer over PostgreSQL, MySQL/MariaDB and SQLite.
//!
//! Features write each statement once as a [`Sql`] with `$N` placeholders and run it inside a
//! [`Tx`] from [`Db::read`] or [`Db::write`]. A transaction carries its caller's deadline: every
//! statement and the commit run under it. Running out of time before `COMMIT` is sent is
//! `deadline`; any failure once it was sent is `outcome_uncertain`. Dropping a transaction
//! without committing rolls it back and returns its connection to the pool; a connection
//! whose statement was cut short is closed instead.
mod mysql;
mod pg;
pub mod schema;
mod sql;
pub(crate) mod sqlite;

use crate::{
    config::{Backend, DbConfig},
    error::Error,
};
pub use broker_store::schema::Dialect;
pub use sql::{Row, Sql, Value};
pub use sqlite::Lite;
use sqlx_mysql::MySqlPool;
use sqlx_postgres::PgPool;
use std::time::Instant;

#[derive(Clone)]
pub enum Db {
    Postgres(PgPool),
    MySql(MySqlPool),
    Sqlite(Lite),
}
impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Db({:?})", self.dialect())
    }
}

pub(crate) fn corrupt<E>(_: E) -> Error {
    Error::internal("corrupt_row", "stored value has an unexpected type")
}
fn error(error: sqlx_core::error::Error) -> Error {
    match error {
        sqlx_core::error::Error::PoolClosed => Error::closed(),
        sqlx_core::error::Error::PoolTimedOut => Error::deadline(),
        error
            if error
                .as_database_error()
                .is_some_and(|e| e.is_unique_violation()) =>
        {
            Error::duplicate()
        }
        _ => Error::storage(),
    }
}

impl Db {
    /// Connects and brings the schema up to date before returning, within the configured
    /// startup budget.
    pub async fn open(config: &DbConfig) -> Result<Self, Error> {
        let deadline = Instant::now() + config.startup;
        let db = match &config.backend {
            Backend::Postgres(server) => Self::Postgres(pg::connect(server, deadline).await?),
            Backend::Mysql(server) => Self::MySql(mysql::connect(server, deadline).await?),
            Backend::Sqlite(path) => Self::Sqlite(Lite::open(path, deadline).await?),
        };
        match schema::migrate(&db, deadline).await {
            Ok(()) => Ok(db),
            Err(error) => {
                let _ = db.close(Instant::now()).await;
                Err(error)
            }
        }
    }
    pub fn dialect(&self) -> Dialect {
        match self {
            Self::Postgres(_) => Dialect::Postgres,
            Self::MySql(_) => Dialect::Mysql,
            Self::Sqlite(_) => Dialect::Sqlite,
        }
    }
    /// A read-only snapshot: every statement sees the same committed state (REPEATABLE READ on
    /// PostgreSQL and MySQL, one deferred transaction on SQLite). Finish it with
    /// [`Tx::commit`]; dropping it also releases it.
    pub async fn read(&self, deadline: Instant) -> Result<Tx, Error> {
        self.begin(true, deadline).await
    }
    /// A serialised read-write transaction at READ COMMITTED (`BEGIN IMMEDIATE` on SQLite).
    pub async fn write(&self, deadline: Instant) -> Result<Tx, Error> {
        self.begin(false, deadline).await
    }
    async fn begin(&self, read: bool, deadline: Instant) -> Result<Tx, Error> {
        let conn = match self {
            Self::Postgres(pool) => Conn::Pg(Some(timed(deadline, pg::begin(pool, read)).await?)),
            Self::MySql(pool) => Conn::My(Some(timed(deadline, mysql::begin(pool, read)).await?)),
            Self::Sqlite(lite) => Conn::Lite(lite.begin(read, deadline).await?),
        };
        Ok(Tx {
            conn,
            deadline,
            failed: false,
            done: false,
            in_flight: false,
            pooled: true,
        })
    }
    /// Answers whether the database takes a read before `deadline` (`SELECT 1` in a read
    /// snapshot), for the readiness probe.
    pub async fn ping(&self, deadline: Instant) -> Result<(), Error> {
        static PING: Sql = Sql::new("SELECT 1");
        let mut tx = self.read(deadline).await?;
        tx.one(&PING, &[]).await?;
        tx.commit().await
    }
    /// A MySQL connection outside any transaction, for DDL (which commits implicitly).
    pub(crate) async fn session(&self, deadline: Instant) -> Result<Tx, Error> {
        let Self::MySql(pool) = self else {
            return self.write(deadline).await;
        };
        let conn = timed(deadline, async { pool.acquire().await.map_err(error) }).await?;
        // GET_LOCK and any raw transaction belong to the session: it ends by closing.
        Ok(Tx {
            conn: Conn::My(Some(conn)),
            deadline,
            failed: false,
            done: false,
            in_flight: false,
            pooled: false,
        })
    }
    /// Stops new work and closes every connection, waiting for current owners.
    pub async fn close(&self, deadline: Instant) -> Result<(), Error> {
        match self {
            Self::Postgres(pool) => close_pool(pool.close(), deadline).await,
            Self::MySql(pool) => close_pool(pool.close(), deadline).await,
            Self::Sqlite(lite) => lite.close(deadline).await,
        }
    }
}
async fn close_pool(close: impl Future<Output = ()>, deadline: Instant) -> Result<(), Error> {
    // Building the close future already stops admission; finish it even past the deadline.
    tokio::pin!(close);
    match tokio::time::timeout_at(deadline.into(), &mut close).await {
        Ok(()) => Ok(()),
        Err(_) => {
            close.await;
            Err(Error::deadline())
        }
    }
}
async fn timed<T>(
    deadline: Instant,
    work: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout_at(deadline.into(), work)
        .await
        .unwrap_or_else(|_| Err(Error::deadline()))
}

enum Conn {
    Pg(Option<pg::Conn>),
    My(Option<mysql::Conn>),
    Lite(sqlite::LiteTx),
}

/// One transaction. Every call runs under the deadline given to [`Db::read`]/[`Db::write`].
pub struct Tx {
    conn: Conn,
    deadline: Instant,
    /// A statement failed: PostgreSQL has aborted the transaction, so never send COMMIT.
    failed: bool,
    done: bool,
    /// A networked statement is awaiting its reply; dropped now, the protocol is mid-message.
    in_flight: bool,
    /// A dropped transaction rolls back and its connection returns to the pool; else it closes.
    pooled: bool,
}
impl std::fmt::Debug for Tx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tx")
    }
}

/// Runs one networked statement; a timeout leaves the protocol mid-message, so the
/// connection is discarded.
macro_rules! net {
    ($self:ident, $slot:expr, $f:path $(, $arg:expr)*) => {{
        let deadline = $self.deadline;
        let conn = $slot.as_mut().ok_or_else(Error::closed)?;
        $self.in_flight = true;
        let outcome = tokio::time::timeout_at(deadline.into(), $f(conn $(, $arg)*)).await;
        $self.in_flight = false;
        match outcome {
            Ok(result) => result,
            Err(_) => {
                if let Some(mut conn) = $slot.take() {
                    conn.close_on_drop();
                }
                Err(Error::deadline())
            }
        }
    }};
}

impl Tx {
    pub fn dialect(&self) -> Dialect {
        match self.conn {
            Conn::Pg(_) => Dialect::Postgres,
            Conn::My(_) => Dialect::Mysql,
            Conn::Lite(_) => Dialect::Sqlite,
        }
    }
    /// Nothing is sent once the deadline has passed.
    fn live(&mut self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            self.failed = true;
            return Err(Error::deadline());
        }
        Ok(())
    }
    fn track<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    /// Runs a statement and returns the number of rows it changed.
    pub async fn exec(&mut self, sql: &'static Sql, params: &[Value]) -> Result<u64, Error> {
        self.live()?;
        let (text, order) = sql.text(self.dialect());
        let result = match &mut self.conn {
            Conn::Pg(slot) => net!(self, slot, pg::exec, text, params),
            Conn::My(slot) => net!(self, slot, mysql::exec, text, order.unwrap_or(&[]), params),
            Conn::Lite(tx) => tx.exec(self.deadline, text, params).await,
        };
        self.track(result)
    }
    /// The first row, if any.
    pub async fn one(&mut self, sql: &'static Sql, params: &[Value]) -> Result<Option<Row>, Error> {
        self.live()?;
        let (text, order) = sql.text(self.dialect());
        let result = match &mut self.conn {
            Conn::Pg(slot) => net!(self, slot, pg::one, text, params),
            Conn::My(slot) => net!(self, slot, mysql::one, text, order.unwrap_or(&[]), params),
            Conn::Lite(tx) => tx
                .all(self.deadline, text, params, 1)
                .await
                .map(|rows| rows.into_iter().next()),
        };
        self.track(result)
    }
    pub async fn all(&mut self, sql: &'static Sql, params: &[Value]) -> Result<Vec<Row>, Error> {
        self.live()?;
        let (text, order) = sql.text(self.dialect());
        let result = match &mut self.conn {
            Conn::Pg(slot) => net!(self, slot, pg::all, text, params),
            Conn::My(slot) => net!(self, slot, mysql::all, text, order.unwrap_or(&[]), params),
            Conn::Lite(tx) => tx.all(self.deadline, text, params, usize::MAX).await,
        };
        self.track(result)
    }
    /// Dialect-specific SQL without parameters (DDL, locks). Never pass caller input.
    pub(crate) async fn raw(&mut self, sql: &str) -> Result<(), Error> {
        self.live()?;
        let result = match &mut self.conn {
            Conn::Pg(slot) => net!(self, slot, pg::raw, sql),
            Conn::My(slot) => net!(self, slot, mysql::raw, sql),
            Conn::Lite(tx) => tx.raw(self.deadline, sql).await,
        };
        self.track(result)
    }
    pub async fn commit(mut self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::storage());
        }
        self.live()?;
        // Once COMMIT is sent, any failure leaves the outcome unknown.
        let uncertain = |_| Error::outcome_uncertain();
        match &mut self.conn {
            Conn::Pg(slot) => net!(self, slot, pg::commit).map_err(uncertain)?,
            Conn::My(slot) => net!(self, slot, mysql::commit).map_err(uncertain)?,
            Conn::Lite(tx) => tx.commit(self.deadline).await?,
        }
        self.done = true;
        Ok(())
    }
}
impl Drop for Tx {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let close = self.in_flight || !self.pooled;
        match &mut self.conn {
            Conn::Pg(Some(conn)) if close => conn.close_on_drop(),
            Conn::My(Some(conn)) if close => conn.close_on_drop(),
            Conn::Pg(Some(conn)) => pg::rollback_on_release(conn),
            Conn::My(Some(conn)) => mysql::rollback_on_release(conn),
            _ => {}
        }
    }
}
