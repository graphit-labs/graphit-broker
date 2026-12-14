//! The database matrix: run one suite on SQLite, PostgreSQL, MySQL 8 and MariaDB.
//!
//! `backend_test!(case, ...)` turns each `async fn case(backend: Backend)` into a module of
//! per-backend tests (`case::sqlite`, `case::postgres`, `case::mysql`, `case::mariadb`). The
//! server backends start a private Docker container each and are `#[ignore = "docker"]`;
//! run them with `cargo nextest run --profile docker --run-ignored only`.
use crate::{command, postgres};
use broker_control::{
    ConnectionLimits, Credentials, DbConfig, Endpoint, Error, FlowLimits, db::Db,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use sqlx_core::connection::Connection;
use sqlx_mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode};
use std::{
    num::{NonZeroU16, NonZeroUsize},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Sqlite,
    Postgres,
    Mysql,
    Mariadb,
}

const MYSQL_IMAGE: &str =
    "mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242";
const MARIADB_IMAGE: &str =
    "mariadb@sha256:73c35e8483b56390cc98f8d6d9840244bd03c929aea7109490641b9389a18088";
const PASSWORD: &str = "ephemeral-backend-fixture";

pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// One empty database on one backend, removed on drop.
pub struct Harness {
    pub backend: Backend,
    server: Server,
}
enum Server {
    Sqlite(TempDir),
    Postgres(postgres::Fixture),
    My(MyFixture),
}

impl Backend {
    pub async fn start(self) -> Harness {
        let server = match self {
            Self::Sqlite => Server::Sqlite(tempfile::tempdir().unwrap()),
            Self::Postgres => Server::Postgres(postgres::Fixture::new(true).await),
            Self::Mysql => Server::My(MyFixture::new(MYSQL_IMAGE).await),
            Self::Mariadb => Server::My(MyFixture::new(MARIADB_IMAGE).await),
        };
        Harness {
            backend: self,
            server,
        }
    }
}
impl Harness {
    /// Opens (and migrates) the database; every call shares the same storage.
    pub async fn open(&self) -> Result<Db, Error> {
        Db::open(&self.config()).await
    }
    /// The database as a server would configure it.
    pub fn config(&self) -> DbConfig {
        match &self.server {
            Server::Sqlite(_) => {
                let budget = Duration::from_secs(20);
                DbConfig::sqlite(
                    self.sqlite_path(),
                    budget,
                    budget,
                    budget,
                    postgres::limits(),
                )
                .unwrap()
            }
            Server::Postgres(fixture) => fixture.config(4),
            Server::My(fixture) => fixture.config(),
        }
    }
    /// The `database:` block of a server configuration for this harness. The server's CA is
    /// written to `dir/database-ca.pem`.
    pub fn server_yaml(&self, dir: &Path) -> serde_json::Value {
        let network = |backend: &str,
                       port: u16,
                       database: &str,
                       user: &str,
                       password: &str,
                       ca: &[u8]| {
            std::fs::write(dir.join("database-ca.pem"), ca).unwrap();
            serde_json::json!({
                "backend": backend, "host": if backend == "mysql" { "localhost" } else { "127.0.0.1" },
                "port": port, "database": database, "username": user, "password": password,
                "ca_file": "database-ca.pem", "pool": {"max_connections": 4}
            })
        };
        match &self.server {
            Server::Sqlite(_) => serde_json::json!({
                "backend": "sqlite", "path": self.sqlite_path(), "startup_timeout": "20s",
                "operation_timeout": "20s", "shutdown_timeout": "5s"
            }),
            Server::Postgres(f) => network(
                "postgres",
                f.port,
                "postgres",
                "postgres",
                "ephemeral-fixture",
                &f.ca,
            ),
            Server::My(f) => network("mysql", f.port, "broker", "root", PASSWORD, &f.ca),
        }
    }
    /// Freezes (`docker pause`) or thaws the database server, so its clients stall until
    /// their deadlines. SQLite has no server to freeze.
    pub fn freeze(&self, frozen: bool) {
        let id = match &self.server {
            Server::Postgres(fixture) => fixture.id(),
            Server::My(fixture) => &fixture.id,
            Server::Sqlite(_) => panic!("SQLite has no server to freeze"),
        };
        let output = command::output(
            Command::new("docker").args([if frozen { "pause" } else { "unpause" }, id]),
            &[],
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    pub fn sqlite_path(&self) -> PathBuf {
        match &self.server {
            Server::Sqlite(dir) => dir.path().join("private").join("broker.db"),
            _ => panic!("not a SQLite harness"),
        }
    }
}

struct MyFixture {
    id: String,
    _certificates: TempDir,
    port: u16,
    ca: Vec<u8>,
}
impl Drop for MyFixture {
    fn drop(&mut self) {
        let _ = command::output(
            Command::new("docker").args(["rm", "--force", "--volumes", &self.id]),
            &[],
            Instant::now() + Duration::from_secs(60),
        );
    }
}
fn docker(args: &[&str]) -> String {
    let output = command::output(
        Command::new("docker").args(args),
        &[],
        Instant::now() + Duration::from_secs(120),
    )
    .expect("Docker executable");
    assert!(output.status.success(), "docker {} failed", args[0]);
    String::from_utf8(output.stdout).unwrap()
}
fn readable_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The server runs under its own uid inside the container.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}
impl MyFixture {
    async fn new(image: &str) -> Self {
        let mut builder = tempfile::Builder::new();
        builder.prefix("broker-backend-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o755));
        }
        let certificates = builder.tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Graphit backend fixture CA");
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let key = KeyPair::generate().unwrap();
        let mut server = CertificateParams::new(vec!["localhost".into()]).unwrap();
        server
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server.use_authority_key_identifier_extension = true;
        let cert = server.signed_by(&key, &issuer).unwrap();
        let dir = certificates.path();
        readable_file(&dir.join("ca.pem"), ca.pem().as_bytes());
        readable_file(&dir.join("server.pem"), cert.pem().as_bytes());
        readable_file(&dir.join("server.key"), key.serialize_pem().as_bytes());
        let mut fixture = Self {
            id: format!(
                "broker-backend-{}",
                dir.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_ascii_lowercase()
            ),
            _certificates: certificates,
            port: 1,
            ca: ca.pem().into_bytes(),
        };
        let mount = format!("{}:/certs:ro", fixture._certificates.path().display());
        let password = format!("MYSQL_ROOT_PASSWORD={PASSWORD}");
        docker(&[
            "create",
            "--name",
            &fixture.id,
            "--publish",
            "127.0.0.1::3306",
            "--env",
            &password,
            "--env",
            "MYSQL_ROOT_HOST=%",
            "--env",
            "MYSQL_DATABASE=broker",
            "--volume",
            &mount,
            image,
            "--ssl-ca=/certs/ca.pem",
            "--ssl-cert=/certs/server.pem",
            "--ssl-key=/certs/server.key",
        ]);
        docker(&["start", &fixture.id]);
        let port = docker(&["port", &fixture.id, "3306/tcp"]);
        fixture.port = port
            .lines()
            .next()
            .and_then(|line| line.trim().strip_prefix("127.0.0.1:"))
            .and_then(|port| port.parse().ok())
            .expect("published MySQL port");
        // The entrypoint restarts the server after initialising; wait for the TLS listener.
        let end = Instant::now() + Duration::from_secs(120);
        loop {
            let options = MySqlConnectOptions::new()
                .host("localhost")
                .port(fixture.port)
                .username("root")
                .password(PASSWORD)
                .database("broker")
                .ssl_mode(MySqlSslMode::VerifyIdentity)
                .ssl_ca_from_pem(fixture.ca.clone());
            let attempt = tokio::time::timeout(
                Duration::from_secs(5),
                MySqlConnection::connect_with(&options),
            )
            .await;
            if let Ok(Ok(connection)) = attempt {
                let _ = connection.close().await;
                break;
            }
            assert!(Instant::now() < end, "MySQL fixture startup deadline");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        fixture
    }
    fn config(&self) -> DbConfig {
        DbConfig::mysql(
            Endpoint {
                host: "localhost".into(),
                port: NonZeroU16::new(self.port).unwrap(),
                database: "broker".into(),
            },
            Credentials::new("root".into(), Zeroizing::new(PASSWORD.into())),
            self.ca.clone(),
            ConnectionLimits {
                text_bytes: n(1024),
                ca_bytes: n(16_384),
            },
            postgres::pool(4),
            FlowLimits {
                provider_bytes: n(128),
                request_bytes: n(128),
                continuation_bytes: n(512),
            },
        )
        .unwrap()
    }
}
fn n(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

/// Generates `mod case { sqlite, postgres, mysql, mariadb }` for each `async fn case(Backend)`.
#[macro_export]
macro_rules! backend_test {
    ($($case:ident),+ $(,)?) => {$(
        mod $case {
            use $crate::backend::Backend;
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn sqlite() {
                super::$case(Backend::Sqlite).await
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            #[ignore = "docker"]
            async fn postgres() {
                super::$case(Backend::Postgres).await
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            #[ignore = "docker"]
            async fn mysql() {
                super::$case(Backend::Mysql).await
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            #[ignore = "docker"]
            async fn mariadb() {
                super::$case(Backend::Mariadb).await
            }
        }
    )+};
}
