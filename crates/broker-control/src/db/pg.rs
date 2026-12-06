//! PostgreSQL: one sqlx pool, VerifyFull TLS, READ COMMITTED writes and REPEATABLE READ,
//! READ ONLY reads (one snapshot for every statement of the read).
use super::{Row, Value, corrupt as decode, error};
use crate::{
    config::{Server, sql_milliseconds},
    error::Error,
};
use sqlx_core::{
    connection::ConnectOptions,
    encode::{Encode, IsNull},
    error::BoxDynError,
    pool::PoolConnection,
    row::Row as _,
    sql_str::SqlSafeStr,
    transaction::TransactionManager,
    type_info::TypeInfo,
    types::Type,
    value::ValueRef,
};
use sqlx_postgres::{
    PgArgumentBuffer, PgConnectOptions, PgPool, PgPoolOptions, PgRow, PgSslMode,
    PgTransactionManager, PgTypeInfo, Postgres, types::Oid,
};
use std::time::Instant;

pub(super) type Conn = PoolConnection<Postgres>;

/// The explicit fields replace the environment-fed ones SQLx would read; `new_without_pgpass`
/// bypasses PGPASSFILE.
fn options(server: &Server) -> Result<PgConnectOptions, Error> {
    let pool = &server.pool;
    Ok(PgConnectOptions::new_without_pgpass()
        .host(&server.endpoint.host)
        .port(server.endpoint.port.get())
        .database(&server.endpoint.database)
        .username(&server.credentials.username)
        .password(&server.credentials.password)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(server.ca_pem.clone())
        .application_name("graphit-broker-rust-control")
        .statement_cache_capacity(pool.statement_cache_capacity)
        .options([
            ("search_path", "pg_catalog,public".to_owned()),
            (
                "statement_timeout",
                sql_milliseconds(pool.statement_timeout)?.to_string(),
            ),
            (
                "lock_timeout",
                sql_milliseconds(pool.lock_timeout)?.to_string(),
            ),
            (
                "idle_in_transaction_session_timeout",
                sql_milliseconds(pool.idle_transaction_timeout)?.to_string(),
            ),
        ])
        .disable_statement_logging())
}

pub(super) async fn connect(server: &Server, deadline: Instant) -> Result<PgPool, Error> {
    let options = options(server)?;
    let pool = &server.pool;
    tokio::time::timeout_at(
        deadline.min(Instant::now() + pool.connect_timeout).into(),
        PgPoolOptions::new()
            .max_connections(pool.max_connections.get())
            .min_connections(pool.min_connections)
            .acquire_timeout(pool.acquire_timeout)
            .max_lifetime(pool.max_lifetime)
            .idle_timeout(pool.idle_timeout)
            .connect_with(options),
    )
    .await
    .map_err(|_| Error::deadline())?
    .map_err(|_| Error::unavailable("connection", "database connection failed"))
}

pub(super) async fn begin(pool: &PgPool, read: bool) -> Result<Conn, Error> {
    let mut conn = pool.acquire().await.map_err(error)?;
    let sql = if read {
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"
    } else {
        "BEGIN ISOLATION LEVEL READ COMMITTED"
    };
    // sqlx tracks the transaction, so a dropped one is rolled back on release.
    match PgTransactionManager::begin(&mut conn, Some(sql.into_sql_str())).await {
        Ok(()) => Ok(conn),
        Err(e) => {
            conn.close_on_drop();
            Err(error(e))
        }
    }
}
pub(super) async fn commit(conn: &mut Conn) -> Result<(), Error> {
    PgTransactionManager::commit(conn).await.map_err(error)
}
/// Queues `ROLLBACK`; the pool sends it before the connection is reused.
pub(super) fn rollback_on_release(conn: &mut Conn) {
    PgTransactionManager::start_rollback(conn);
}

/// A NULL whose type the server infers from the statement (parameter OID 0).
struct Null;
impl Type<Postgres> for Null {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(0))
    }
}
impl Encode<'_, Postgres> for Null {
    fn encode_by_ref(&self, _: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Ok(IsNull::Yes)
    }
}

type Query<'q> = sqlx_core::query::Query<'q, Postgres, sqlx_postgres::PgArguments>;
fn query<'q>(sql: &'static str, params: &'q [Value]) -> Query<'q> {
    params
        .iter()
        .fold(sqlx_core::query::query(sql), |q, value| match value {
            Value::Int(v) => q.bind(*v),
            Value::Text(v) => q.bind(v.as_str()),
            Value::Bytes(v) => q.bind(v.as_slice()),
            Value::Null => q.bind(Null),
        })
}
pub(super) async fn exec(
    conn: &mut Conn,
    sql: &'static str,
    params: &[Value],
) -> Result<u64, Error> {
    let done = query(sql, params)
        .execute(&mut **conn)
        .await
        .map_err(error)?;
    Ok(done.rows_affected())
}
pub(super) async fn all(
    conn: &mut Conn,
    sql: &'static str,
    params: &[Value],
) -> Result<Vec<Row>, Error> {
    let rows = query(sql, params)
        .fetch_all(&mut **conn)
        .await
        .map_err(error)?;
    rows.iter().map(row).collect()
}
pub(super) async fn one(
    conn: &mut Conn,
    sql: &'static str,
    params: &[Value],
) -> Result<Option<Row>, Error> {
    let found = query(sql, params)
        .fetch_optional(&mut **conn)
        .await
        .map_err(error)?;
    found.as_ref().map(row).transpose()
}
pub(super) async fn raw(conn: &mut Conn, sql: &str) -> Result<(), Error> {
    sqlx_core::raw_sql::raw_sql(sqlx_core::sql_str::AssertSqlSafe(sql.to_owned()))
        .execute(&mut **conn)
        .await
        .map_err(error)?;
    Ok(())
}

fn row(row: &PgRow) -> Result<Row, Error> {
    (0..row.len())
        .map(|i| {
            let raw = row.try_get_raw(i).map_err(decode)?;
            if raw.is_null() {
                return Ok(Value::Null);
            }
            let kind = raw.type_info().name().to_owned();
            Ok(match kind.as_str() {
                "INT8" => Value::Int(row.try_get(i).map_err(decode)?),
                "INT4" => Value::Int(row.try_get::<i32, _>(i).map_err(decode)?.into()),
                "INT2" => Value::Int(row.try_get::<i16, _>(i).map_err(decode)?.into()),
                "BOOL" => Value::Int(row.try_get::<bool, _>(i).map_err(decode)?.into()),
                "BYTEA" => Value::Bytes(row.try_get(i).map_err(decode)?),
                _ => Value::Text(row.try_get(i).map_err(decode)?),
            })
        })
        .collect::<Result<_, _>>()
        .map(Row)
}
