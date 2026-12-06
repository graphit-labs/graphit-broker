//! MySQL 8 and MariaDB: one sqlx pool with VerifyIdentity TLS, utf8mb4_bin, UTC and
//! READ COMMITTED sessions; reads run at REPEATABLE READ, one snapshot for every statement.
//! Statements avoid `RETURNING`; upserts use
//! `ON DUPLICATE KEY UPDATE c=VALUES(c)`, which both servers accept.
use super::{Row, Value, corrupt as decode, error};
use crate::{config::Server, error::Error};
use sqlx_core::{
    connection::ConnectOptions,
    pool::{PoolConnection, PoolOptions},
    row::Row as _,
    sql_str::SqlSafeStr,
    transaction::TransactionManager,
    type_info::TypeInfo,
    value::ValueRef,
};
use sqlx_mysql::{
    MySql, MySqlConnectOptions, MySqlPool, MySqlRow, MySqlSslMode, MySqlTransactionManager,
};
use std::time::Instant;

pub(super) type Conn = PoolConnection<MySql>;

const SQL_MODES: &str = "ONLY_FULL_GROUP_BY,STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION";

fn options(server: &Server) -> MySqlConnectOptions {
    MySqlConnectOptions::new()
        .host(&server.endpoint.host)
        .port(server.endpoint.port.get())
        .database(&server.endpoint.database)
        .username(&server.credentials.username)
        .password(&server.credentials.password)
        .ssl_mode(MySqlSslMode::VerifyIdentity)
        .ssl_ca_from_pem(server.ca_pem.clone())
        .pipes_as_concat(false)
        .no_engine_substitution(false)
        .charset("utf8mb4")
        .collation("utf8mb4_bin")
        .timezone(Some("+00:00".to_owned()))
        .statement_cache_capacity(server.pool.statement_cache_capacity)
        .enable_cleartext_plugin(false)
        .disable_statement_logging()
}

pub(super) async fn connect(server: &Server, deadline: Instant) -> Result<MySqlPool, Error> {
    let pool = &server.pool;
    // InnoDB waits whole seconds for row locks.
    let lock_wait = pool.lock_timeout.as_secs().max(1);
    let session = format!(
        "SET SESSION sql_mode='{SQL_MODES}',time_zone='+00:00',foreign_key_checks=1,unique_checks=1,sql_quote_show_create=1,innodb_lock_wait_timeout={lock_wait}"
    );
    let pool = PoolOptions::<MySql>::new()
        .max_connections(pool.max_connections.get())
        .min_connections(pool.min_connections)
        .acquire_timeout(pool.acquire_timeout)
        .max_lifetime(pool.max_lifetime)
        .idle_timeout(pool.idle_timeout)
        .after_connect(move |conn, _| {
            let session = session.clone();
            Box::pin(async move {
                for sql in [
                    session,
                    "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED".to_owned(),
                    "SET NAMES utf8mb4 COLLATE utf8mb4_bin".to_owned(),
                ] {
                    sqlx_core::raw_sql::raw_sql(sqlx_core::sql_str::AssertSqlSafe(sql))
                        .execute(&mut *conn)
                        .await?;
                }
                Ok(())
            })
        })
        .connect_lazy_with(options(server));
    // Prove the endpoint, TLS identity and session settings before reporting success.
    let probe = tokio::time::timeout_at(
        deadline
            .min(Instant::now() + server.pool.connect_timeout)
            .into(),
        pool.acquire(),
    )
    .await;
    match probe {
        Ok(Ok(_)) => Ok(pool),
        Ok(Err(_)) => Err(Error::unavailable(
            "connection",
            "database connection failed",
        )),
        Err(_) => Err(Error::deadline()),
    }
}

pub(super) async fn begin(pool: &MySqlPool, read: bool) -> Result<Conn, Error> {
    let mut conn = pool.acquire().await.map_err(error)?;
    // SET TRANSACTION applies to the next transaction only; the session stays READ COMMITTED.
    // sqlx tracks the transaction, so a dropped one is rolled back on release.
    let begun = async {
        if read {
            sqlx_core::raw_sql::raw_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
        }
        let sql = if read {
            "START TRANSACTION READ ONLY"
        } else {
            "START TRANSACTION"
        };
        MySqlTransactionManager::begin(&mut conn, Some(sql.into_sql_str())).await
    };
    match begun.await {
        Ok(()) => Ok(conn),
        Err(e) => {
            conn.close_on_drop();
            Err(error(e))
        }
    }
}
pub(super) async fn commit(conn: &mut Conn) -> Result<(), Error> {
    MySqlTransactionManager::commit(conn).await.map_err(error)
}
/// Queues `ROLLBACK`; the pool sends it before the connection is reused.
pub(super) fn rollback_on_release(conn: &mut Conn) {
    MySqlTransactionManager::start_rollback(conn);
}

type Query<'q> = sqlx_core::query::Query<'q, MySql, sqlx_mysql::MySqlArguments>;
fn query<'q>(sql: &'static str, order: &[usize], params: &'q [Value]) -> Result<Query<'q>, Error> {
    order
        .iter()
        .try_fold(sqlx_core::query::query(sql), |q, index| {
            Ok(match params.get(*index).ok_or_else(arity)? {
                Value::Int(v) => q.bind(*v),
                Value::Text(v) => q.bind(v.as_str()),
                Value::Bytes(v) => q.bind(v.as_slice()),
                Value::Null => q.bind(None::<i64>),
            })
        })
}
fn arity() -> Error {
    Error::internal("parameters", "statement parameter count mismatch")
}
pub(super) async fn exec(
    conn: &mut Conn,
    sql: &'static str,
    order: &[usize],
    params: &[Value],
) -> Result<u64, Error> {
    let done = query(sql, order, params)?
        .execute(&mut **conn)
        .await
        .map_err(error)?;
    Ok(done.rows_affected())
}
pub(super) async fn all(
    conn: &mut Conn,
    sql: &'static str,
    order: &[usize],
    params: &[Value],
) -> Result<Vec<Row>, Error> {
    let rows = query(sql, order, params)?
        .fetch_all(&mut **conn)
        .await
        .map_err(error)?;
    rows.iter().map(row).collect()
}
pub(super) async fn one(
    conn: &mut Conn,
    sql: &'static str,
    order: &[usize],
    params: &[Value],
) -> Result<Option<Row>, Error> {
    let found = query(sql, order, params)?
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

fn row(row: &MySqlRow) -> Result<Row, Error> {
    (0..row.len())
        .map(|i| {
            let raw = row.try_get_raw(i).map_err(decode)?;
            if raw.is_null() {
                return Ok(Value::Null);
            }
            let kind = raw.type_info().name().to_owned();
            Ok(if kind.ends_with("UNSIGNED") {
                let value: u64 = row.try_get(i).map_err(decode)?;
                Value::Int(i64::try_from(value).map_err(decode)?)
            } else if kind.contains("INT") || kind == "BOOLEAN" {
                Value::Int(row.try_get(i).map_err(decode)?)
            } else if let Ok(text) = row.try_get::<String, _>(i) {
                // sqlx decodes a string from any collation but `binary`; `_bin` text
                // columns carry MySQL's BINARY flag and so the names VARBINARY and LONGBLOB.
                Value::Text(text)
            } else if kind.ends_with("BLOB") {
                Value::Bytes(row.try_get(i).map_err(decode)?)
            } else {
                let bytes: Vec<u8> = row.try_get(i).map_err(decode)?;
                Value::Text(String::from_utf8(bytes).map_err(decode)?)
            })
        })
        .collect::<Result<_, _>>()
        .map(Row)
}
