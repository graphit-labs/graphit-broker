//! PostgreSQL: one sqlx pool, VerifyFull TLS, READ COMMITTED writes and READ ONLY reads.
use super::{Row, Value, corrupt as decode, error};
use crate::{PostgresConfig, error::Error};
use sqlx_core::{
    encode::{Encode, IsNull},
    error::BoxDynError,
    pool::PoolConnection,
    row::Row as _,
    type_info::TypeInfo,
    types::Type,
    value::ValueRef,
};
use sqlx_postgres::{
    PgArgumentBuffer, PgPool, PgPoolOptions, PgRow, PgTypeInfo, Postgres, types::Oid,
};
use std::time::Instant;

pub(super) type Conn = PoolConnection<Postgres>;

pub(super) async fn connect(config: &PostgresConfig, deadline: Instant) -> Result<PgPool, Error> {
    let options = config.options().map_err(|_| configuration())?;
    let pool = &config.pool;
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
fn configuration() -> Error {
    Error::internal("configuration", "invalid database configuration")
}

pub(super) async fn begin(pool: &PgPool, read: bool) -> Result<Conn, Error> {
    let mut conn = pool.acquire().await.map_err(error)?;
    let sql = if read {
        "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY"
    } else {
        "BEGIN ISOLATION LEVEL READ COMMITTED"
    };
    match sqlx_core::raw_sql::raw_sql(sql).execute(&mut *conn).await {
        Ok(_) => Ok(conn),
        Err(e) => {
            conn.close_on_drop();
            Err(error(e))
        }
    }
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

pub(super) async fn select(
    conn: &mut sqlx_postgres::PgConnection,
    sql: &'static str,
) -> Result<Vec<Row>, Error> {
    let rows = sqlx_core::query::query(sql)
        .fetch_all(conn)
        .await
        .map_err(error)?;
    rows.iter().map(row).collect()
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
                _ => Value::Text(row.try_get(i).map_err(decode)?),
            })
        })
        .collect::<Result<_, _>>()
        .map(Row)
}
