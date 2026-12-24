//! Numbered per-dialect migrations recorded in `schema_migrations(version)`.
//!
//! A per-dialect startup lock serialises concurrent starters: `pg_advisory_xact_lock` on
//! PostgreSQL, `GET_LOCK` on MySQL/MariaDB and `BEGIN IMMEDIATE` on SQLite. PostgreSQL and
//! SQLite run every pending migration and the built-in seeds in one transaction. MySQL DDL
//! commits implicitly, so each MySQL migration is small and idempotent (`IF NOT EXISTS`) and is
//! recorded right after its statements; a crash in between re-runs it harmlessly.
//!
//! A database with broker tables but no ledger is refused, and so is one migrated by a newer
//! broker; nothing is ever dropped or recreated.
use super::{Db, Dialect, Sql, Tx, Value};
use crate::{error::Error, flow::now_micros};
use broker_store::{
    schema::{
        MIGRATION_1_TABLES, MIGRATION_2_TABLES, MIGRATION_3_TABLES, MIGRATION_4_TABLES,
        MIGRATION_5_TABLES, MIGRATION_6_TABLES, MIGRATION_8_TABLES, MIGRATION_9_TABLES,
        MIGRATION_10_TABLES, SchemaVersion, TABLES, Table, migration_7_statements,
    },
    seeds::InitialSeeds,
    time::TimestampMicros,
};
use std::{collections::BTreeSet, time::Instant};

const PG_STARTUP_LOCK: i64 = i64::from_be_bytes(*b"GBRKINIT");
const MYSQL_STARTUP_LOCK: &str = "graphit-broker-rust-control-startup-v1";

struct Migration {
    version: i64,
    statements: fn(Dialect) -> Vec<String>,
}
/// Append only. Never edit a released migration; add the next number instead.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: initial,
    },
    Migration {
        version: 2,
        statements: indexing,
    },
    Migration {
        version: 3,
        statements: embeddings,
    },
    Migration {
        version: 4,
        statements: mesh,
    },
    Migration {
        version: 5,
        statements: mesh_resources,
    },
    Migration {
        version: 6,
        statements: mesh_v2,
    },
    Migration {
        version: 7,
        statements: ai_keys,
    },
    Migration {
        version: 8,
        statements: mesh_history,
    },
    Migration {
        version: 9,
        statements: usage,
    },
    Migration {
        version: 10,
        statements: ai_credentials,
    },
];
pub const LATEST: i64 = MIGRATIONS[MIGRATIONS.len() - 1].version;

/// Each table's `CREATE TABLE IF NOT EXISTS` and index statements, so every statement is
/// idempotent (MySQL commits each one on its own).
fn create(dialect: Dialect, tables: &[Table]) -> Vec<String> {
    tables
        .iter()
        .flat_map(|table| table.statements(dialect))
        .map(|statement| qualify(dialect, statement))
        .collect()
}
/// Migration 1: the frozen first table list, plus its `schema_meta` row.
fn initial(dialect: Dialect) -> Vec<String> {
    let mut statements = create(dialect, MIGRATION_1_TABLES);
    let meta = format!(
        "INSERT INTO schema_meta(id,format,epoch) VALUES(1,'{}',{})",
        SchemaVersion::FORMAT,
        SchemaVersion::EPOCH
    );
    statements.push(match dialect {
        Dialect::Mysql => format!("{meta} ON DUPLICATE KEY UPDATE id=VALUES(id)"),
        _ => format!("{meta} ON CONFLICT(id) DO NOTHING"),
    });
    statements
}
/// Migration 2: grant management and repository indexing.
fn indexing(dialect: Dialect) -> Vec<String> {
    create(dialect, MIGRATION_2_TABLES)
}
/// Migration 3: the persistent embedding cache.
fn embeddings(dialect: Dialect) -> Vec<String> {
    create(dialect, MIGRATION_3_TABLES)
}
/// Migration 4: the service mesh, with its one `mesh_state` row.
fn mesh(dialect: Dialect) -> Vec<String> {
    let mut statements = create(dialect, MIGRATION_4_TABLES);
    let state = "INSERT INTO mesh_state(id,revision,updated_at) VALUES(1,0,0)";
    statements.push(match dialect {
        Dialect::Mysql => format!("{state} ON DUPLICATE KEY UPDATE id=VALUES(id)"),
        _ => format!("{state} ON CONFLICT(id) DO NOTHING"),
    });
    statements
}
/// Migration 5: the resources each mesh system owns, for the graph's owner labels. The next
/// recomputation fills it.
fn mesh_resources(dialect: Dialect) -> Vec<String> {
    create(dialect, MIGRATION_5_TABLES)
}
/// Migration 6: the mesh moves to `graphit.mesh/v2` (agent-maintained mesh files), with a
/// details row per system. `graphit.mesh/v1` documents and the resolution built from them are
/// dropped: v2 cannot read them, and each indexing worker pushes its branch's v2 document the
/// next time it indexes the branch. Deleting is idempotent, as MySQL needs.
fn mesh_v2(dialect: Dialect) -> Vec<String> {
    let mut statements = create(dialect, MIGRATION_6_TABLES);
    statements.extend(
        [
            "mesh_edges",
            "mesh_system_resources",
            "mesh_systems",
            "mesh_documents",
        ]
        .map(|table| format!("DELETE FROM {table}")),
    );
    statements
}
/// Migration 7: people's own AI provider keys, encrypted (replaced by migration 10).
fn ai_keys(dialect: Dialect) -> Vec<String> {
    migration_7_statements(dialect)
        .into_iter()
        .map(|statement| qualify(dialect, statement))
        .collect()
}
/// Migration 8: the mesh keeps its history. Each stored document becomes its version's first
/// revision; copying is idempotent, as MySQL needs.
fn mesh_history(dialect: Dialect) -> Vec<String> {
    let mut statements = create(dialect, MIGRATION_8_TABLES);
    statements.push(
        "INSERT INTO mesh_revisions(project_id,version,revision,recorded_at,retired,commit_sha,\
         document) SELECT d.project_id,d.version,1,d.updated_at,0,d.commit_sha,d.document \
         FROM mesh_documents d WHERE NOT EXISTS (SELECT 1 FROM mesh_revisions r \
         WHERE r.project_id=d.project_id AND r.version=d.version)"
            .to_owned(),
    );
    statements
}
/// Migration 9: usage reported by Graphit installations.
fn usage(dialect: Dialect) -> Vec<String> {
    create(dialect, MIGRATION_9_TABLES)
}
/// Migration 10: AI credentials have a kind. Every stored key becomes an `api_key` credential;
/// its ciphertext stays valid because it is sealed for the same owner and provider. MySQL
/// cannot roll DDL back, so a rerun after the drop recreates the old table empty first.
fn ai_credentials(dialect: Dialect) -> Vec<String> {
    let mut statements = ai_keys(dialect);
    statements.extend(create(dialect, MIGRATION_10_TABLES));
    statements.push(
        "INSERT INTO ai_credentials(owner,provider,kind,secret_ciphertext,hint,created_at,\
         updated_at) SELECT k.owner,k.provider,'api_key',k.key_ciphertext,k.hint,k.created_at,\
         k.updated_at FROM ai_provider_keys k WHERE NOT EXISTS (SELECT 1 FROM ai_credentials c \
         WHERE c.owner=k.owner AND c.provider=k.provider)"
            .to_owned(),
    );
    statements.push("DROP TABLE ai_provider_keys".to_owned());
    statements
}
/// PostgreSQL sessions search `pg_catalog` first, so new tables and indexes name their schema.
fn qualify(dialect: Dialect, ddl: String) -> String {
    if dialect != Dialect::Postgres {
        ddl
    } else if ddl.starts_with("CREATE INDEX ") {
        ddl.replacen(" ON ", " ON public.", 1)
    } else {
        ddl.replacen(
            "CREATE TABLE IF NOT EXISTS ",
            "CREATE TABLE IF NOT EXISTS public.",
            1,
        )
    }
}
fn ledger(dialect: Dialect) -> String {
    let table = qualify(
        dialect,
        "CREATE TABLE IF NOT EXISTS schema_migrations(version BIGINT NOT NULL PRIMARY KEY, applied_at BIGINT NOT NULL)".into(),
    );
    match dialect {
        Dialect::Mysql => {
            format!("{table} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin")
        }
        _ => table,
    }
}

static PG_TABLES: Sql =
    Sql::new("SELECT tablename::text FROM pg_catalog.pg_tables WHERE schemaname='public'");
static MYSQL_TABLES: Sql =
    Sql::new("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()");
static SQLITE_TABLES: Sql = Sql::new("SELECT name FROM sqlite_schema WHERE type='table'");
static PG_LOCK: Sql = Sql::new("SELECT pg_catalog.pg_advisory_xact_lock($1)");
static MYSQL_LOCK: Sql = Sql::new("SELECT CAST(GET_LOCK($1,$2) AS SIGNED)");
static VERSIONS: Sql = Sql::new("SELECT version FROM schema_migrations");
static RECORD: Sql = Sql::new("INSERT INTO schema_migrations(version,applied_at) VALUES($1,$2)");
static SEED_ROLE: Sql = Sql::with_mysql(
    "INSERT INTO roles(name,created_at) VALUES($1,$2) ON CONFLICT(name) DO NOTHING",
    "INSERT INTO roles(name,created_at) VALUES($1,$2) ON DUPLICATE KEY UPDATE name=VALUES(name)",
);
static CLEAR_PERMISSIONS: Sql = Sql::new("DELETE FROM role_permissions WHERE role=$1");
static SEED_PERMISSION: Sql = Sql::new("INSERT INTO role_permissions(role,action) VALUES($1,$2)");
static SEED_ACL: Sql = Sql::with_mysql(
    "INSERT INTO resource_acl_state(id,revision,updated_at) VALUES(1,$1,$2) ON CONFLICT(id) DO NOTHING",
    "INSERT INTO resource_acl_state(id,revision,updated_at) VALUES(1,$1,$2) ON DUPLICATE KEY UPDATE id=VALUES(id)",
);

pub fn too_new() -> Error {
    Error::internal(
        "schema_too_new",
        "the database was migrated by a newer broker; upgrade the broker",
    )
}
pub fn unsupported() -> Error {
    Error::internal(
        "schema_unsupported",
        "the database holds tables this broker does not recognise",
    )
}
fn clock() -> Result<i64, Error> {
    now_micros().map_err(|_| Error::internal("clock", "invalid system clock"))
}

/// Brings the schema to [`LATEST`] and refreshes the built-in roles.
pub(crate) async fn migrate(db: &Db, deadline: Instant) -> Result<(), Error> {
    let dialect = db.dialect();
    let mut tx = db.session(deadline).await?;
    match dialect {
        Dialect::Postgres => {
            tx.exec(&PG_LOCK, &[PG_STARTUP_LOCK.into()]).await?;
        }
        Dialect::Mysql => {
            let seconds = deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let locked = tx
                .one(
                    &MYSQL_LOCK,
                    &[MYSQL_STARTUP_LOCK.into(), (seconds as i64).into()],
                )
                .await?
                .map(|row| row.opt_int(0))
                .transpose()?
                .flatten();
            match locked {
                Some(1) => {}
                Some(_) => return Err(Error::deadline()),
                None => return Err(Error::storage()),
            }
        }
        // `BEGIN IMMEDIATE` already holds the write lock.
        Dialect::Sqlite => {}
    }
    let now = clock()?;
    let applied = applied(&mut tx).await?;
    for migration in MIGRATIONS.iter().filter(|m| !applied.contains(&m.version)) {
        for statement in (migration.statements)(dialect) {
            tx.raw(&statement).await?;
        }
        tx.exec(&RECORD, &[migration.version.into(), now.into()])
            .await?;
    }
    if dialect == Dialect::Mysql {
        // The session ends by closing its connection, which also releases GET_LOCK.
        tx.raw("START TRANSACTION").await?;
        seed(&mut tx, now).await?;
        return tx
            .raw("COMMIT")
            .await
            .map_err(|_| Error::outcome_uncertain());
    }
    seed(&mut tx, now).await?;
    tx.commit().await
}

async fn tables(tx: &mut Tx) -> Result<BTreeSet<String>, Error> {
    let sql = match tx.dialect() {
        Dialect::Postgres => &PG_TABLES,
        Dialect::Mysql => &MYSQL_TABLES,
        Dialect::Sqlite => &SQLITE_TABLES,
    };
    tx.all(sql, &[])
        .await?
        .into_iter()
        .map(|mut row| row.take_text(0))
        .collect()
}

/// The applied versions, creating the ledger in an empty database first.
async fn applied(tx: &mut Tx) -> Result<BTreeSet<i64>, Error> {
    let tables = tables(tx).await?;
    let versions = if tables.contains("schema_migrations") {
        tx.all(&VERSIONS, &[])
            .await?
            .iter()
            .map(|row| row.int(0))
            .collect::<Result<BTreeSet<_>, _>>()?
    } else if TABLES.iter().any(|table| tables.contains(table.name())) {
        return Err(unsupported());
    } else {
        tx.raw(&ledger(tx.dialect())).await?;
        BTreeSet::new()
    };
    if versions.iter().any(|version| *version > LATEST) {
        return Err(too_new());
    }
    Ok(versions)
}

async fn seed(tx: &mut Tx, now: i64) -> Result<(), Error> {
    let seeds = InitialSeeds::new(
        TimestampMicros::new(now).map_err(|_| Error::internal("clock", "invalid system clock"))?,
    );
    for role in seeds.roles() {
        let name: Value = role.name().into();
        tx.exec(&SEED_ROLE, &[name.clone(), now.into()]).await?;
        tx.exec(&CLEAR_PERMISSIONS, std::slice::from_ref(&name))
            .await?;
        for action in role.actions() {
            tx.exec(&SEED_PERMISSION, &[name.clone(), action.as_str().into()])
                .await?;
        }
    }
    tx.exec(&SEED_ACL, &[seeds.acl_revision().into(), now.into()])
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_render_every_declared_table_once_for_every_dialect() {
        for dialect in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
            let statements = initial(dialect);
            assert_eq!(statements.len(), MIGRATION_1_TABLES.len() + 1);
            assert!(statements.iter().all(|s| !s.contains("$")));
        }
        let mut all: Vec<_> = MIGRATION_1_TABLES
            .iter()
            .chain(MIGRATION_2_TABLES)
            .chain(MIGRATION_3_TABLES)
            .chain(MIGRATION_4_TABLES)
            .chain(MIGRATION_5_TABLES)
            .chain(MIGRATION_6_TABLES)
            .chain(MIGRATION_8_TABLES)
            .chain(MIGRATION_9_TABLES)
            .chain(MIGRATION_10_TABLES)
            .collect();
        all.sort_by_key(|table| table.name());
        let mut declared: Vec<_> = TABLES.iter().collect();
        declared.sort_by_key(|table| table.name());
        assert_eq!(all, declared);
        assert!(initial(Dialect::Postgres)[0].starts_with("CREATE TABLE IF NOT EXISTS public."));
        let pg = indexing(Dialect::Postgres);
        assert!(pg.iter().any(|s| s
            == "CREATE INDEX IF NOT EXISTS indexing_jobs_queue ON public.indexing_jobs(state, run_after)"));
        let mysql = indexing(Dialect::Mysql);
        assert_eq!(mysql.len(), MIGRATION_2_TABLES.len());
        assert!(
            mysql
                .iter()
                .any(|s| s.contains("INDEX indexing_jobs_queue(state, run_after)"))
        );
        assert!(ledger(Dialect::Mysql).ends_with("COLLATE=utf8mb4_bin"));
        assert!(embeddings(Dialect::Postgres).iter().any(|s| s
            == "CREATE INDEX IF NOT EXISTS embedding_vectors_used ON public.embedding_vectors(used_at)"));
        assert!(embeddings(Dialect::Mysql)[0].contains("embedding LONGBLOB NOT NULL"));
        assert!(embeddings(Dialect::Sqlite)[0].contains("embedding BLOB NOT NULL"));
        let mesh = mesh(Dialect::Postgres);
        assert!(
            mesh.iter().any(|s| s
                == "CREATE INDEX IF NOT EXISTS mesh_edges_to ON public.mesh_edges(to_project)")
        );
        assert!(mesh.last().unwrap().ends_with("ON CONFLICT(id) DO NOTHING"));
        assert!(super::mesh(Dialect::Mysql)[1].contains("document LONGTEXT NOT NULL"));
        assert!(mesh_resources(Dialect::Mysql)[0].contains("resources_json LONGTEXT NOT NULL"));
        let v2 = mesh_v2(Dialect::Postgres);
        assert!(v2[0].starts_with("CREATE TABLE IF NOT EXISTS public.mesh_system_details"));
        assert_eq!(v2.last().unwrap(), "DELETE FROM mesh_documents");
        assert!(mesh_v2(Dialect::Mysql)[0].contains("details_json LONGTEXT NOT NULL"));
        assert!(
            ai_keys(Dialect::Postgres)[0]
                .starts_with("CREATE TABLE IF NOT EXISTS public.ai_provider_keys")
        );
        let history = mesh_history(Dialect::Mysql);
        assert!(
            history[0].contains("document LONGTEXT,") || history[0].contains("document LONGTEXT")
        );
        assert!(history.last().unwrap().contains("WHERE NOT EXISTS"));
        let credentials = ai_credentials(Dialect::Postgres);
        assert!(credentials[1].starts_with("CREATE TABLE IF NOT EXISTS public.ai_credentials"));
        assert_eq!(credentials.last().unwrap(), "DROP TABLE ai_provider_keys");
        assert_eq!(LATEST, 10);
    }
}
