use crate::{ControlError, flow::now_micros};
use broker_store::{
    schema::{Dialect, SchemaVersion, TABLES},
    seeds::InitialSeeds,
    time::TimestampMicros,
};
use sqlx_core::{sql_str::AssertSqlSafe, transaction::Transaction};
use sqlx_postgres::{PgConnection, Postgres};

pub(crate) const STARTUP_LOCK: i64 = i64::from_be_bytes(*b"GBRKINIT");

async fn inventory(tx: &mut Transaction<'_, Postgres>) -> Result<Vec<String>, ControlError> {
    sqlx_core::query_scalar::query_scalar("SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f','S') ORDER BY c.relname")
        .fetch_all(&mut **tx).await.map_err(|_| ControlError::SchemaRejected)
}

pub(crate) async fn initialize(tx: &mut Transaction<'_, Postgres>) -> Result<(), ControlError> {
    sqlx_core::query::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(STARTUP_LOCK)
        .execute(&mut **tx)
        .await
        .map_err(|_| ControlError::Storage)?;
    let existing = inventory(tx).await?;
    let fresh = existing.is_empty();
    if !fresh {
        let mut expected: Vec<_> = TABLES.iter().map(|v| v.name().to_owned()).collect();
        expected.sort();
        if existing != expected {
            return Err(ControlError::SchemaRejected);
        }
        let (format, epoch): (String, i64) =
            sqlx_core::query_as::query_as("SELECT format,epoch FROM public.schema_meta WHERE id=1")
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| ControlError::SchemaRejected)?;
        SchemaVersion::validate(&format, epoch).map_err(|_| ControlError::SchemaRejected)?;
    } else {
        for table in TABLES {
            sqlx_core::query::query(AssertSqlSafe(
                table.create_statement(Dialect::Postgres).replacen(
                    "CREATE TABLE IF NOT EXISTS ",
                    "CREATE TABLE IF NOT EXISTS public.",
                    1,
                ),
            ))
            .execute(&mut **tx)
            .await
            .map_err(|_| ControlError::Storage)?;
        }
    }
    let seeds =
        InitialSeeds::new(TimestampMicros::new(now_micros()?).map_err(|_| ControlError::Clock)?);
    let now = seeds.timestamp().as_i64();
    for role in seeds.roles() {
        sqlx_core::query::query(
            "INSERT INTO public.roles(name,created_at) VALUES($1,$2) ON CONFLICT(name) DO NOTHING",
        )
        .bind(role.name())
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|_| ControlError::Storage)?;
        sqlx_core::query::query("DELETE FROM public.role_permissions WHERE role=$1")
            .bind(role.name())
            .execute(&mut **tx)
            .await
            .map_err(|_| ControlError::Storage)?;
        for action in role.actions() {
            sqlx_core::query::query(
                "INSERT INTO public.role_permissions(role,action) VALUES($1,$2)",
            )
            .bind(role.name())
            .bind(action.as_str())
            .execute(&mut **tx)
            .await
            .map_err(|_| ControlError::Storage)?;
        }
    }
    sqlx_core::query::query("INSERT INTO public.resource_acl_state(id,revision,updated_at) VALUES(1,$1,$2) ON CONFLICT(id) DO NOTHING")
        .bind(seeds.acl_revision()).bind(now).execute(&mut **tx).await.map_err(|_| ControlError::Storage)?;
    if fresh {
        sqlx_core::query::query("INSERT INTO public.schema_meta(id,format,epoch) VALUES(1,$1,$2)")
            .bind(SchemaVersion::FORMAT)
            .bind(SchemaVersion::EPOCH)
            .execute(&mut **tx)
            .await
            .map_err(|_| ControlError::Storage)?;
    }
    Ok(())
}

/// One isolation choice for bootstrap, save and consume; never inherit the role default.
pub(crate) async fn transaction(
    connection: &mut PgConnection,
) -> Result<Transaction<'_, Postgres>, ControlError> {
    use sqlx_core::connection::Connection;
    connection
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(|_| ControlError::Storage)
}
