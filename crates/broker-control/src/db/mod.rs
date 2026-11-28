//! One database layer over PostgreSQL, MySQL/MariaDB and SQLite.
//!
//! Features write each statement once as a [`Sql`] with `$N` placeholders and run it inside a
//! [`Tx`] from [`Db::read`] or [`Db::write`]. A transaction carries its caller's deadline: every
//! statement and the commit run under it. Running out of time before `COMMIT` is sent is
//! `deadline`; any failure once it was sent is `outcome_uncertain`. Dropping a transaction
//! without committing rolls it back (SQLite) or discards its connection (PostgreSQL, MySQL).
mod mysql;
mod pg;
pub mod schema;
mod sql;
pub(crate) mod sqlite;

use crate::{PostgresConfig, error::Error, mysql::MySqlControlConfig};
pub use broker_store::schema::Dialect;
pub use sql::{Row, Sql, Value};
pub use sqlite::Lite;
use sqlx_mysql::MySqlPool;
use sqlx_postgres::PgPool;
use std::{path::Path, time::Instant};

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
    /// Connects and brings the schema up to date before returning.
    pub async fn postgres(config: &PostgresConfig, deadline: Instant) -> Result<Self, Error> {
        let db = Self::Postgres(pg::connect(config, deadline).await?);
        db.migrated(deadline).await
    }
    pub async fn mysql(config: &MySqlControlConfig, deadline: Instant) -> Result<Self, Error> {
        let db = Self::MySql(mysql::connect(config, deadline).await?);
        db.migrated(deadline).await
    }
    pub async fn sqlite(path: &Path, deadline: Instant) -> Result<Self, Error> {
        let db = Self::Sqlite(Lite::open(path, deadline).await?);
        db.migrated(deadline).await
    }
    async fn migrated(self, deadline: Instant) -> Result<Self, Error> {
        match schema::migrate(&self, deadline).await {
            Ok(()) => Ok(self),
            Err(error) => {
                let _ = self.close(Instant::now()).await;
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
    /// A read-only snapshot. Finish it with [`Tx::commit`]; dropping it also releases it.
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
        })
    }
    /// A MySQL connection outside any transaction, for DDL (which commits implicitly).
    pub(crate) async fn session(&self, deadline: Instant) -> Result<Tx, Error> {
        let Self::MySql(pool) = self else {
            return self.write(deadline).await;
        };
        let conn = timed(deadline, async { pool.acquire().await.map_err(error) }).await?;
        Ok(Tx {
            conn: Conn::My(Some(conn)),
            deadline,
            failed: false,
            done: false,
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

/// Runs a parameterless statement on a PostgreSQL connection that a flow not yet on this
/// layer already holds, decoding rows the same way [`Tx::all`] does.
pub(crate) async fn pg_select(
    conn: &mut sqlx_postgres::PgConnection,
    sql: &'static str,
) -> Result<Vec<Row>, Error> {
    pg::select(conn, sql).await
}
/// The SQLite counterpart of [`pg_select`], on a borrowed `rusqlite` connection.
pub(crate) fn sqlite_select(conn: &rusqlite::Connection, sql: &str) -> Result<Vec<Row>, Error> {
    sqlite::select(conn, sql)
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
        match tokio::time::timeout_at(deadline.into(), $f(conn $(, $arg)*)).await {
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
            Conn::Pg(slot) => net!(self, slot, pg::raw, "COMMIT").map_err(uncertain)?,
            Conn::My(slot) => net!(self, slot, mysql::raw, "COMMIT").map_err(uncertain)?,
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
        // An unfinished transaction never goes back to the pool.
        match &mut self.conn {
            Conn::Pg(Some(conn)) => conn.close_on_drop(),
            Conn::My(Some(conn)) => conn.close_on_drop(),
            _ => {}
        }
    }
}
