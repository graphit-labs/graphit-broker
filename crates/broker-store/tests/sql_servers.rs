//! Opt-in real-server schema qualification; no application pool or private file is exercised.
use broker_store::{
    schema::{Dialect, SchemaVersion, TABLES, schema_statements},
    seeds::InitialSeeds,
    time::TimestampMicros,
};
use broker_test_support::command;
use std::{
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

fn bounded(command: &mut Command, input: &[u8]) -> std::io::Result<Output> {
    command::output(command, input, Instant::now() + Duration::from_secs(60))
}

const MYSQL: &str = "mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242";
const POSTGRES: &str =
    "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3";

struct Server {
    id: String,
    dialect: Dialect,
    _private: tempfile::TempDir,
}
impl Drop for Server {
    fn drop(&mut self) {
        let result = bounded(
            Command::new("docker").args(["rm", "--force", "--volumes", &self.id]),
            &[],
        );
        let removed = result.is_ok_and(|output| output.status.success());
        let absent =
            bounded(Command::new("docker").args(["inspect", &self.id]), &[]).is_ok_and(|output| {
                output.status.code() == Some(1)
                    && String::from_utf8_lossy(&output.stderr)
                        .contains(&format!("No such object: {}", self.id))
            });
        if !thread::panicking() {
            assert!(
                removed && absent,
                "owned SQL fixture cleanup/absence failed"
            );
        } else if !(removed && absent) {
            eprintln!("owned SQL fixture cleanup/absence failed during test unwinding");
        }
    }
}
impl Server {
    fn start(dialect: Dialect) -> Self {
        let private = tempfile::tempdir().unwrap();
        let id = format!(
            "broker-schema-{}",
            private.path().file_name().unwrap().to_str().unwrap()
        );
        // Own the cleanup name before Docker can create a container or lose its ACK.
        let server = Self {
            id,
            dialect,
            _private: private,
        };
        let mut command = Command::new("docker");
        command.args([
            "run",
            "--detach",
            "--rm",
            "--network",
            "none",
            "--name",
            &server.id,
        ]);
        match dialect {
            Dialect::Mysql => {
                command.args([
                    "--env",
                    "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
                    "--env",
                    "MYSQL_DATABASE=fixture",
                    MYSQL,
                ]);
            }
            Dialect::Postgres => {
                command.args([
                    "--env",
                    "POSTGRES_HOST_AUTH_METHOD=trust",
                    "--env",
                    "POSTGRES_DB=fixture",
                    POSTGRES,
                ]);
            }
            Dialect::Sqlite => unreachable!("SQLite has a separate in-memory fixture"),
        }
        let output = bounded(&mut command, &[]).expect("Docker required");
        assert!(
            output.status.success(),
            "start SQL fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let id = String::from_utf8(output.stdout).unwrap().trim().to_owned();
        assert!(id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // TCP excludes the image entrypoints' temporary socket-only servers.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if server.sql("SELECT 1;").status.success() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "SQL fixture startup deadline exceeded"
            );
            thread::sleep(Duration::from_millis(200));
        }
        server
    }
    fn sql(&self, sql: &str) -> Output {
        let mut command = Command::new("docker");
        command.args(["exec", "--interactive"]);
        if self.dialect == Dialect::Postgres {
            command.args(["--env", "PGCONNECT_TIMEOUT=1"]);
        }
        command.arg(&self.id);
        match self.dialect {
            Dialect::Mysql => {
                command.args([
                    "mysql",
                    "--connect-timeout=1",
                    "--protocol=TCP",
                    "--host=127.0.0.1",
                    "--batch",
                    "--raw",
                    "--skip-column-names",
                    "--default-character-set=utf8mb4",
                    "--user=root",
                    "fixture",
                ]);
            }
            Dialect::Postgres => {
                command.args([
                    "psql",
                    "--host=127.0.0.1",
                    "-U",
                    "postgres",
                    "-d",
                    "fixture",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-At",
                ]);
            }
            Dialect::Sqlite => unreachable!(),
        }
        bounded(&mut command, sql.as_bytes()).unwrap()
    }
    #[track_caller]
    fn good(&self, sql: &str) -> String {
        let output = self.sql(sql);
        assert!(
            output.status.success(),
            "SQL fixture statement: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}

fn qualify(dialect: Dialect) {
    let server = Server::start(dialect);
    let ddl = schema_statements(dialect)
        .map(|s| format!("{s};\n"))
        .collect::<String>();
    if dialect == Dialect::Mysql {
        server.good("ALTER DATABASE fixture CHARACTER SET latin1 COLLATE latin1_bin;");
        assert_eq!(server.good("SELECT DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=DATABASE();"),"latin1\tlatin1_bin");
        assert_eq!(
            server.good(&format!("SELECT @@session.sql_quote_show_create;{ddl}")),
            "1",
            "reference CHECK creation session"
        );
    } else {
        server.good(&ddl);
    }
    server.good(&ddl);
    let count = match dialect {
        Dialect::Mysql => {
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE();"
        }
        Dialect::Postgres => {
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public';"
        }
        Dialect::Sqlite => unreachable!(),
    };
    let tables = TABLES.len().to_string();
    assert_eq!(server.good(count), tables);
    if dialect == Dialect::Mysql {
        assert_eq!(server.good("SELECT @@innodb_page_size;"), "16384");
        assert_eq!(server.good("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND engine='InnoDB' AND row_format='Dynamic' AND table_collation='utf8mb4_bin';"), tables);
        assert_eq!(server.good("SELECT data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='embedding_vectors' AND column_name='embedding';"), "longblob");
    }
    qualify_instance_inventory(&server);
    let version = server.good("SELECT VERSION();");
    println!("qualified {dialect:?} server: {version}");
    server.good(&format!(
        "INSERT INTO schema_meta VALUES (1,'{}',{});",
        SchemaVersion::FORMAT,
        SchemaVersion::EPOCH
    ));
    let seeds = InitialSeeds::new(TimestampMicros::new(123).unwrap());
    for role in seeds.roles() {
        server.good(&format!(
            "INSERT INTO roles VALUES ('{}',123);",
            role.name()
        ));
    }
    for (role, action) in seeds.permissions() {
        server.good(&format!(
            "INSERT INTO role_permissions VALUES ('{}','{}');",
            role.name(),
            action.as_str()
        ));
    }
    server.good("INSERT INTO resource_acl_state VALUES (1,1,123);");
    assert_eq!(server.good("SELECT COUNT(*) FROM role_permissions;"), "13");
    assert!(
        !server
            .sql("INSERT INTO role_permissions VALUES ('absent','session.read');")
            .status
            .success()
    );
    server.good("INSERT INTO roles VALUES ('temporary',123); INSERT INTO role_permissions VALUES ('temporary','grants.read'); DELETE FROM roles WHERE name='temporary';");
    assert_eq!(
        server.good("SELECT COUNT(*) FROM role_permissions WHERE role='temporary';"),
        "0"
    );
    let embedding = match dialect {
        Dialect::Postgres => {
            "INSERT INTO embedding_vectors VALUES ('space',0,'input','\\x0000803f'::bytea,NULL,1,1);"
        }
        _ => "INSERT INTO embedding_vectors VALUES ('space',0,'input',X'0000803f',NULL,1,1);",
    };
    server.good(embedding);
    assert!(!server.sql(embedding).status.success());
    assert_eq!(
        server.good("SELECT created_at FROM roles WHERE name='admin';"),
        "123"
    );
}

#[test]
#[ignore = "requires Docker and pinned PostgreSQL image"]
fn postgres_executes_schema_seeds_and_constraints() {
    qualify(Dialect::Postgres);
}

#[test]
#[ignore = "requires Docker and pinned MySQL image"]
fn mysql_executes_schema_seeds_and_constraints() {
    qualify(Dialect::Mysql);
}

fn qualify_instance_inventory(server: &Server) {
    if server.dialect == Dialect::Mysql {
        assert_eq!(server.good("SELECT data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='broker_instance_project_versions' AND column_name='version';"), "longtext");
    }
    assert!(
        !server
            .sql("INSERT INTO broker_instances VALUES (NULL,'issuer','subject',1,1);")
            .status
            .success()
    );
    assert!(!server.sql("INSERT INTO broker_instance_project_versions VALUES ('absent','01KSH1CRFFG8Z74B5ZS78WW808',1,'main');").status.success());
    server.good(
        "INSERT INTO broker_instances VALUES ('instance','https://issuer.example','Subject ',1,2);",
    );
    assert!(
        !server
            .sql("INSERT INTO broker_instances VALUES ('instance','other','subject',3,3);")
            .status
            .success()
    );
    let version = "界😀".repeat(10_000);
    let insert = format!(
        "INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',1,'{version}');"
    );
    server.good(&insert);
    assert!(!server.sql(&insert).status.success());
    assert_eq!(
        server.good(
            "SELECT version FROM broker_instance_project_versions WHERE instance_id='instance';"
        ),
        version
    );
    assert_eq!(
        server.good("SELECT owner_issuer FROM broker_instances WHERE instance_id='instance';"),
        "https://issuer.example"
    );
    // HEX preserves trailing whitespace in the owner tuple across CLI transports.
    let subject_query = match server.dialect {
        Dialect::Mysql => {
            "SELECT HEX(owner_subject) FROM broker_instances WHERE instance_id='instance';"
        }
        Dialect::Postgres => {
            "SELECT upper(encode(convert_to(owner_subject,'UTF8'),'hex')) FROM broker_instances WHERE instance_id='instance';"
        }
        Dialect::Sqlite => unreachable!(),
    };
    assert_eq!(server.good(subject_query), "5375626A65637420");
    for position in [0, -1] {
        assert!(!server.sql(&format!("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',{position},'main');")).status.success());
    }
    server.good("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',2,'main'); DELETE FROM broker_instance_project_versions WHERE instance_id='instance';");
    assert_eq!(
        server.good("SELECT COUNT(*) FROM broker_instances WHERE instance_id='instance';"),
        "1"
    );
    server.good("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',1,'main'); DELETE FROM broker_instances WHERE instance_id='instance';");
    assert_eq!(
        server.good("SELECT COUNT(*) FROM broker_instance_project_versions;"),
        "0"
    );
}
