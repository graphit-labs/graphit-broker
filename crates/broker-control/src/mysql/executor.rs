//! MySQL/MariaDB connection options shared by every pool.
use super::MySqlControlConfig;
use sqlx_core::connection::ConnectOptions;
use sqlx_mysql::{MySqlConnectOptions, MySqlSslMode};

pub(crate) const SQL_MODES: &str = "ONLY_FULL_GROUP_BY,STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION";
pub(crate) fn options(config: &MySqlControlConfig) -> MySqlConnectOptions {
    let mut options = MySqlConnectOptions::new()
        .host(&config.endpoint.host)
        .port(config.endpoint.port.get())
        .database(&config.endpoint.database)
        .username(&config.credentials.username)
        .password(&config.credentials.password)
        .ssl_mode(MySqlSslMode::VerifyIdentity)
        .pipes_as_concat(false)
        .no_engine_substitution(false)
        .charset("utf8mb4")
        .collation("utf8mb4_bin")
        .timezone(Some("+00:00".to_owned()))
        .statement_cache_capacity(0)
        .enable_cleartext_plugin(false)
        .disable_statement_logging();
    if let Some(ca) = &config.ca_pem {
        options = options.ssl_ca_from_pem(ca.clone());
    }
    options
}
