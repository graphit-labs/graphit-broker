use crate::ControlError;
use sqlx_core::transaction::Transaction;
use sqlx_postgres::{PgConnection, Postgres};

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
