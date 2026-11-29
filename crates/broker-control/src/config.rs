//! The database a broker opens: PostgreSQL, MySQL 8/MariaDB or one private SQLite file.
use crate::{Error, FlowLimits};
use std::{
    num::{NonZeroU16, NonZeroU32, NonZeroUsize},
    path::PathBuf,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The TCP address and database name of a PostgreSQL or MySQL/MariaDB server.
pub struct Endpoint {
    pub host: String,
    pub port: NonZeroU16,
    pub database: String,
}
pub struct Credentials {
    pub(crate) username: String,
    pub(crate) password: Zeroizing<String>,
}
impl Credentials {
    pub fn new(username: String, password: Zeroizing<String>) -> Self {
        Self { username, password }
    }
}
broker_security::redacted!(Credentials);
#[derive(Clone, Copy, Debug)]
pub struct ConnectionLimits {
    pub text_bytes: NonZeroUsize,
    pub ca_bytes: NonZeroUsize,
}
/// Pool and I/O budgets of a database server. `statement_timeout`, `lock_timeout` and
/// `idle_transaction_timeout` are PostgreSQL session settings; MySQL/MariaDB use
/// `lock_timeout` as `innodb_lock_wait_timeout` and bound statements by `operation_timeout`.
#[derive(Clone, Copy, Debug)]
pub struct PoolConfig {
    pub max_connections: NonZeroU32,
    pub min_connections: u32,
    pub statement_cache_capacity: usize,
    pub connect_timeout: Duration,
    pub acquire_timeout: Duration,
    pub operation_timeout: Duration,
    pub startup_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub max_lifetime: Duration,
    pub idle_timeout: Duration,
    pub statement_timeout: Duration,
    pub lock_timeout: Duration,
    pub idle_transaction_timeout: Duration,
}
impl PoolConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.min_connections > self.max_connections.get() {
            return Err(configuration());
        }
        for value in [
            self.connect_timeout,
            self.acquire_timeout,
            self.max_lifetime,
            self.idle_timeout,
        ] {
            budget(value)?;
        }
        for value in [
            self.statement_timeout,
            self.lock_timeout,
            self.idle_transaction_timeout,
        ] {
            sql_milliseconds(value)?;
        }
        Ok(())
    }
}
pub(crate) fn sql_milliseconds(value: Duration) -> Result<u32, Error> {
    let milliseconds = value.as_millis();
    if milliseconds == 0 || milliseconds > i32::MAX as u128 {
        return Err(configuration());
    }
    Ok(milliseconds as u32)
}
fn budget(value: Duration) -> Result<Duration, Error> {
    if value.is_zero() || Instant::now().checked_add(value).is_none() {
        return Err(configuration());
    }
    Ok(value)
}
fn configuration() -> Error {
    Error::internal("configuration", "invalid database configuration")
}

/// A PostgreSQL or MySQL/MariaDB server. TLS always verifies the hostname against the
/// pinned WebPKI roots bundled by SQLx plus the supplied CA PEM; there is no plaintext mode.
pub(crate) struct Server {
    pub(crate) endpoint: Endpoint,
    pub(crate) credentials: Credentials,
    pub(crate) ca_pem: Vec<u8>,
    pub(crate) pool: PoolConfig,
}
broker_security::redacted!(Server);
pub(crate) enum Backend {
    Postgres(Server),
    Mysql(Server),
    Sqlite(PathBuf),
}

/// Which database to open, with its startup, per-operation and shutdown budgets.
pub struct DbConfig {
    pub(crate) backend: Backend,
    pub(crate) startup: Duration,
    pub(crate) operation: Duration,
    pub(crate) shutdown: Duration,
    pub(crate) flows: FlowLimits,
}
broker_security::redacted!(DbConfig);
impl DbConfig {
    pub fn postgres(
        endpoint: Endpoint,
        credentials: Credentials,
        ca_pem: Vec<u8>,
        limits: ConnectionLimits,
        pool: PoolConfig,
        flows: FlowLimits,
    ) -> Result<Self, Error> {
        if endpoint.host.starts_with('/') || endpoint.host.contains('\\') {
            return Err(configuration());
        }
        let server = Self::server(endpoint, credentials, ca_pem, limits, pool)?;
        Self::network(Backend::Postgres(server), pool, flows)
    }
    /// MySQL 8 or MariaDB. Continuations are capped at the 64 KiB of a `TEXT` column.
    pub fn mysql(
        endpoint: Endpoint,
        credentials: Credentials,
        ca_pem: Vec<u8>,
        limits: ConnectionLimits,
        pool: PoolConfig,
        flows: FlowLimits,
    ) -> Result<Self, Error> {
        let host = &endpoint.host;
        if host.chars().any(char::is_whitespace)
            || (host.contains(['/', '\\', '@', '?', '#', ':'])
                && host.parse::<std::net::Ipv6Addr>().is_err())
        {
            return Err(configuration());
        }
        let server = Self::server(endpoint, credentials, ca_pem, limits, pool)?;
        let text = NonZeroUsize::new(usize::from(u16::MAX)).expect("non-zero");
        let flows = FlowLimits {
            continuation_bytes: flows.continuation_bytes.min(text),
            ..flows
        };
        Self::network(Backend::Mysql(server), pool, flows)
    }
    /// One private file. In-memory and URI forms are refused.
    pub fn sqlite(
        path: PathBuf,
        startup: Duration,
        operation: Duration,
        shutdown: Duration,
        flows: FlowLimits,
    ) -> Result<Self, Error> {
        let text = path.as_os_str().as_encoded_bytes();
        if text.is_empty()
            || text.contains(&0)
            || path.file_name().is_none()
            || text == b":memory:"
            || text.starts_with(b"file:")
        {
            return Err(configuration());
        }
        Self::budgets(Backend::Sqlite(path), startup, operation, shutdown, flows)
    }
    fn server(
        endpoint: Endpoint,
        credentials: Credentials,
        ca_pem: Vec<u8>,
        limits: ConnectionLimits,
        pool: PoolConfig,
    ) -> Result<Server, Error> {
        pool.validate()?;
        for text in [
            &endpoint.host,
            &endpoint.database,
            &credentials.username,
            &*credentials.password,
        ] {
            if text.is_empty() || text.len() > limits.text_bytes.get() || text.contains('\0') {
                return Err(configuration());
            }
        }
        if ca_pem.is_empty() || ca_pem.len() > limits.ca_bytes.get() {
            return Err(configuration());
        }
        Ok(Server {
            endpoint,
            credentials,
            ca_pem,
            pool,
        })
    }
    fn network(backend: Backend, pool: PoolConfig, flows: FlowLimits) -> Result<Self, Error> {
        Self::budgets(
            backend,
            pool.startup_timeout,
            pool.operation_timeout,
            pool.shutdown_timeout,
            flows,
        )
    }
    fn budgets(
        backend: Backend,
        startup: Duration,
        operation: Duration,
        shutdown: Duration,
        flows: FlowLimits,
    ) -> Result<Self, Error> {
        if [
            flows.provider_bytes,
            flows.request_bytes,
            flows.continuation_bytes,
        ]
        .iter()
        .any(|v| i64::try_from(v.get()).is_err())
        {
            return Err(configuration());
        }
        Ok(Self {
            backend,
            startup: budget(startup)?,
            operation: budget(operation)?,
            shutdown: budget(shutdown)?,
            flows,
        })
    }
    /// The SQLite file, when this is a SQLite database.
    pub fn sqlite_path(&self) -> Option<&std::path::Path> {
        match &self.backend {
            Backend::Sqlite(path) => Some(path),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(value: usize) -> NonZeroUsize {
        NonZeroUsize::new(value).unwrap()
    }
    fn pool() -> PoolConfig {
        let s = Duration::from_secs;
        PoolConfig {
            max_connections: NonZeroU32::new(2).unwrap(),
            min_connections: 0,
            statement_cache_capacity: 0,
            connect_timeout: s(1),
            acquire_timeout: s(1),
            operation_timeout: s(1),
            startup_timeout: s(1),
            shutdown_timeout: s(1),
            max_lifetime: s(1),
            idle_timeout: s(1),
            statement_timeout: s(1),
            lock_timeout: s(1),
            idle_transaction_timeout: s(1),
        }
    }
    fn mysql(host: &str, ca: Vec<u8>, pool: PoolConfig) -> Result<DbConfig, Error> {
        DbConfig::mysql(
            Endpoint {
                host: host.into(),
                port: NonZeroU16::new(3306).unwrap(),
                database: "synthetic-db".into(),
            },
            Credentials::new(
                "synthetic-user".into(),
                Zeroizing::new("synthetic-password".into()),
            ),
            ca,
            ConnectionLimits {
                text_bytes: n(128),
                ca_bytes: n(4096),
            },
            pool,
            FlowLimits {
                provider_bytes: n(100_000),
                request_bytes: n(100_000),
                continuation_bytes: n(100_000),
            },
        )
    }

    #[test]
    fn mysql_caps_continuations_at_text_capacity() {
        let config = mysql("localhost", b"ca".to_vec(), pool()).unwrap();
        assert_eq!(config.flows.continuation_bytes.get(), 65_535);
        assert_eq!(config.flows.provider_bytes.get(), 100_000);
        let large = crate::FlowContinuation::Admin {
            provider_id: "\"".repeat(40_000),
        };
        assert!(large.to_json(config.flows).is_err());
        let debug = format!("{config:?}");
        for private in ["synthetic-db", "synthetic-user", "synthetic-password"] {
            assert!(!debug.contains(private));
        }
    }

    #[test]
    fn invalid_budgets_hosts_and_ca_are_configuration_failures() {
        let mut zero = pool();
        zero.operation_timeout = Duration::ZERO;
        assert!(mysql("localhost", b"ca".to_vec(), zero).is_err());
        assert!(mysql("localhost", Vec::new(), pool()).is_err());
        assert!(mysql("user@host", b"ca".to_vec(), pool()).is_err());
        assert!(mysql("::1", b"ca".to_vec(), pool()).is_ok());
        for path in ["", ":memory:", "file:private.db", "/"] {
            let s = Duration::from_secs(1);
            assert!(
                DbConfig::sqlite(path.into(), s, s, s, FlowLimits::default()).is_err(),
                "{path}"
            );
        }
    }
}
