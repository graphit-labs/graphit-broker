//! SQLite: one write connection behind a tokio mutex plus read-only connections, all in WAL.
//! Every statement runs on the blocking pool; a cancelled or expired statement is interrupted
//! through the connection's `InterruptHandle`, and an open transaction left behind by a
//! cancelled caller is rolled back before the connection is used again.
use super::{Row, Value};
use crate::error::Error;
use rusqlite::{
    Connection, InterruptHandle, OpenFlags, ToSql,
    types::{ToSqlOutput, ValueRef},
};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;

const READERS: usize = 2;
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// The connection owned by one slot. `None` after shutdown.
pub(crate) struct State {
    pub(crate) connection: Connection,
}
pub(crate) type Slot = Arc<Mutex<Option<State>>>;
pub(crate) type Guard = OwnedMutexGuard<Option<State>>;

/// A cheap handle to one SQLite database file.
#[derive(Clone)]
pub struct Lite(Arc<Inner>);
pub(crate) struct Inner {
    pub(crate) write: Slot,
    reads: Vec<Slot>,
    next: AtomicUsize,
    pub(crate) closed: CancellationToken,
}
impl std::fmt::Debug for Lite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lite([REDACTED])")
    }
}

fn connection_error<E>(_: E) -> Error {
    Error::unavailable("connection", "database connection failed")
}

/// Creates missing parent directories and, on first use, the database file with mode 0600.
/// SQLite gives its WAL and shared-memory files the database file's permissions.
pub(crate) fn prepare(path: &Path) -> Result<(), Error> {
    let private = |_| Error::internal("private_file", "database file access rejected");
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(private)?;
    }
    match graphit_fs::create_private_database_file(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(private(error)),
    }
}

fn open_writer(path: &Path, deadline: Instant) -> Result<Connection, Error> {
    prepare(path)?;
    // No CREATE flag: the file already exists with private permissions.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE;
    let connection = Connection::open_with_flags(path, flags).map_err(connection_error)?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(connection_error)?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(connection_error)?;
    connection
        .pragma_update(None, "trusted_schema", "OFF")
        .map_err(connection_error)?;
    let mode: String = loop {
        match connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0)) {
            Ok(mode) => break mode,
            // Simultaneous starters contend for the journal-mode lock; the pragma is idempotent.
            Err(error)
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(connection_error(error)),
        }
    };
    let foreign_keys: i64 = connection
        .pragma_query_value(None, "foreign_keys", |row| row.get(0))
        .map_err(connection_error)?;
    if mode != "wal" || foreign_keys != 1 {
        return Err(connection_error(()));
    }
    Ok(connection)
}
fn open_reader(path: &Path) -> Result<Connection, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE;
    let connection = Connection::open_with_flags(path, flags).map_err(connection_error)?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(connection_error)?;
    connection
        .pragma_update(None, "trusted_schema", "OFF")
        .map_err(connection_error)?;
    Ok(connection)
}
fn slot(connection: Connection) -> Slot {
    Arc::new(Mutex::new(Some(State { connection })))
}

impl Lite {
    /// Opens the private file in WAL mode with one writer and the read-only connections.
    pub(crate) async fn open(path: &Path, deadline: Instant) -> Result<Self, Error> {
        let path = path.to_owned();
        let job = tokio::task::spawn_blocking(move || {
            let writer = open_writer(&path, deadline)?;
            let readers = (0..READERS)
                .map(|_| open_reader(&path))
                .collect::<Result<Vec<_>, _>>()?;
            Ok::<_, Error>((writer, readers))
        });
        let (writer, readers) = tokio::time::timeout_at(deadline.into(), job)
            .await
            .map_err(|_| Error::deadline())?
            .map_err(|_| Error::storage())??;
        Ok(Self(Arc::new(Inner {
            write: slot(writer),
            reads: readers.into_iter().map(slot).collect(),
            next: AtomicUsize::new(0),
            closed: CancellationToken::new(),
        })))
    }
    pub(crate) fn inner(&self) -> &Inner {
        &self.0
    }

    async fn acquire(&self, read: bool, deadline: Instant) -> Result<Guard, Error> {
        if self.0.closed.is_cancelled() {
            return Err(Error::closed());
        }
        let slot = if read {
            if let Some(guard) = self
                .0
                .reads
                .iter()
                .find_map(|slot| slot.clone().try_lock_owned().ok())
            {
                return Ok(guard);
            }
            let next = self.0.next.fetch_add(1, Ordering::Relaxed) % self.0.reads.len();
            &self.0.reads[next]
        } else {
            &self.0.write
        };
        tokio::select! {
            guard = tokio::time::timeout_at(deadline.into(), slot.clone().lock_owned()) => {
                guard.map_err(|_| Error::deadline())
            }
            () = self.0.closed.cancelled() => Err(Error::closed()),
        }
    }

    pub(super) async fn begin(&self, read: bool, deadline: Instant) -> Result<LiteTx, Error> {
        let guard = self.acquire(read, deadline).await?;
        let interrupt = guard
            .as_ref()
            .ok_or_else(Error::closed)?
            .connection
            .get_interrupt_handle();
        let mut tx = LiteTx {
            guard: Some(guard),
            interrupt,
            cancelled: Arc::new(AtomicBool::new(false)),
            in_flight: false,
            phase: Phase::Running,
        };
        let begin = if read { "BEGIN" } else { "BEGIN IMMEDIATE" };
        tx.run(deadline, move |c| {
            rollback_open(c);
            c.execute_batch(begin)
        })
        .await?;
        Ok(tx)
    }

    /// Stops admission, then closes every connection once its current owner releases it.
    /// Past `end` the close still completes, so no native work is detached, and the result
    /// is `deadline`.
    pub(crate) async fn close(&self, end: Instant) -> Result<(), Error> {
        self.0.closed.cancel();
        let mut expired = Instant::now() >= end;
        let mut result = Ok(());
        for slot in std::iter::once(&self.0.write).chain(&self.0.reads) {
            let acquire = slot.clone().lock_owned();
            tokio::pin!(acquire);
            let mut owner = if expired {
                acquire.await
            } else {
                match tokio::time::timeout_at(end.into(), &mut acquire).await {
                    Ok(owner) => owner,
                    Err(_) => {
                        expired = true;
                        acquire.await
                    }
                }
            };
            let Some(state) = owner.take() else {
                continue;
            };
            // The blocking close keeps the guard so nobody observes a half-closed slot.
            let mut job = tokio::task::spawn_blocking(move || {
                let closed = state.connection.close().is_ok();
                drop(owner);
                closed
            });
            let closed = if expired {
                job.await
            } else {
                match tokio::time::timeout_at(end.into(), &mut job).await {
                    Ok(closed) => closed,
                    Err(_) => {
                        expired = true;
                        job.await
                    }
                }
            };
            if !matches!(closed, Ok(true)) {
                result = Err(Error::storage());
            }
        }
        if expired {
            Err(Error::deadline())
        } else {
            result
        }
    }
}

/// Rolls back a transaction a cancelled caller left open on this connection.
pub(crate) fn rollback_open(connection: &Connection) {
    if !connection.is_autocommit() {
        let _ = connection.execute_batch("ROLLBACK");
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Running,
    Committing,
    Committed,
}

/// One transaction holding its connection's slot.
pub(super) struct LiteTx {
    /// `None` while a statement runs on the blocking pool, which then owns the guard.
    guard: Option<Guard>,
    interrupt: InterruptHandle,
    cancelled: Arc<AtomicBool>,
    in_flight: bool,
    phase: Phase,
}
impl LiteTx {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.interrupt.interrupt();
    }
    async fn run<T: Send + 'static>(
        &mut self,
        deadline: Instant,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, Error> {
        let guard = self.guard.take().ok_or_else(Error::closed)?;
        let cancelled = self.cancelled.clone();
        let mut job = tokio::task::spawn_blocking(move || {
            let result = match guard.as_ref() {
                Some(state) if !cancelled.load(Ordering::Acquire) => {
                    f(&state.connection).map_err(Some)
                }
                _ => Err(None),
            };
            (guard, result)
        });
        self.in_flight = true;
        let outcome = tokio::time::timeout_at(deadline.into(), &mut job).await;
        self.in_flight = false;
        match outcome {
            Ok(Ok((guard, result))) => {
                self.guard = Some(guard);
                result.map_err(|error| error.map_or_else(Error::closed, error_of))
            }
            Ok(Err(_)) => Err(Error::storage()),
            Err(_) => {
                // The detached job still owns the guard; the next owner rolls back.
                self.cancel();
                Err(if self.phase == Phase::Committing {
                    Error::outcome_uncertain()
                } else {
                    Error::deadline()
                })
            }
        }
    }
    pub(super) async fn exec(
        &mut self,
        deadline: Instant,
        sql: &'static str,
        params: &[Value],
    ) -> Result<u64, Error> {
        let params = params.to_vec();
        self.run(deadline, move |c| {
            let changed = c
                .prepare(sql)?
                .execute(rusqlite::params_from_iter(params.iter()))?;
            Ok(changed as u64)
        })
        .await
    }
    pub(super) async fn all(
        &mut self,
        deadline: Instant,
        sql: &'static str,
        params: &[Value],
        limit: usize,
    ) -> Result<Vec<Row>, Error> {
        let params = params.to_vec();
        self.run(deadline, move |c| {
            let mut statement = c.prepare(sql)?;
            let width = statement.column_count();
            let mut rows = statement.query(rusqlite::params_from_iter(params.iter()))?;
            let mut out = Vec::new();
            while out.len() < limit
                && let Some(row) = rows.next()?
            {
                out.push(Row((0..width)
                    .map(|i| value(row, i))
                    .collect::<Result<_, _>>()?));
            }
            Ok(out)
        })
        .await
    }
    pub(super) async fn raw(&mut self, deadline: Instant, sql: &str) -> Result<(), Error> {
        let sql = sql.to_owned();
        self.run(deadline, move |c| c.execute_batch(&sql)).await
    }
    pub(super) async fn commit(&mut self, deadline: Instant) -> Result<(), Error> {
        if self.guard.is_none() {
            return Err(Error::closed());
        }
        self.phase = Phase::Committing;
        match self.run(deadline, |c| c.execute_batch("COMMIT")).await {
            Ok(()) => {
                self.phase = Phase::Committed;
                Ok(())
            }
            Err(_) => Err(Error::outcome_uncertain()),
        }
    }
}
impl Drop for LiteTx {
    fn drop(&mut self) {
        if self.in_flight {
            // Dropped mid-statement: stop the native work; its owner rolls back later.
            self.cancel();
            return;
        }
        let Some(guard) = self.guard.take() else {
            return;
        };
        if self.phase == Phase::Committed {
            return;
        }
        let rollback = move || {
            if let Some(state) = guard.as_ref() {
                rollback_open(&state.connection);
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(rollback)),
            Err(_) => rollback(),
        }
    }
}

pub(super) fn select(conn: &Connection, sql: &str) -> Result<Vec<Row>, Error> {
    let mut statement = conn.prepare(sql).map_err(error_of)?;
    let width = statement.column_count();
    statement
        .query_map([], |row| (0..width).map(|i| value(row, i)).collect())
        .map_err(error_of)?
        .map(|row| row.map(Row).map_err(error_of))
        .collect()
}

fn value(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Value> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(value) => Value::Int(value),
        ValueRef::Text(bytes) => {
            Value::Text(String::from_utf8(bytes.to_vec()).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    index,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?)
        }
        other => {
            return Err(rusqlite::Error::InvalidColumnType(
                index,
                String::new(),
                other.data_type(),
            ));
        }
    })
}
impl ToSql for Value {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            Self::Int(value) => ToSqlOutput::from(*value),
            Self::Text(value) => ToSqlOutput::from(value.as_str()),
            Self::Null => ToSqlOutput::from(rusqlite::types::Null),
        })
    }
}
fn error_of(error: rusqlite::Error) -> Error {
    match error.sqlite_error().map(|e| e.extended_code) {
        Some(
            rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY | rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE,
        ) => Error::duplicate(),
        _ => Error::storage(),
    }
}
