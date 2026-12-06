//! The database layer behaves the same on every backend.
use broker_control::db::{Db, Dialect, Row, Sql, Value, schema::LATEST};
use broker_store::schema::{SchemaVersion, TABLES};
use broker_test_support::{
    backend::{Backend, Harness, deadline},
    backend_test,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

backend_test!(
    placeholders_rewrite_and_bind_repeatedly,
    values_round_trip,
    commit_failure_is_uncertain,
    deadline_before_commit_writes_nothing,
    duplicate_key_is_a_conflict,
    reads_are_one_snapshot_and_never_block_writers,
    dropped_transactions_roll_back_and_keep_their_connection,
    concurrent_startup_migrates_once,
    fresh_install_records_every_migration,
    pre_ledger_database_is_refused,
    newer_database_is_refused,
);

/// A statement built at run time; leaked so it lives as long as its cached rewrite.
fn sql(text: String) -> &'static Sql {
    Box::leak(Box::new(Sql::new(Box::leak(text.into_boxed_str()))))
}
async fn rows(db: &Db, sql: &'static Sql, params: &[Value]) -> Vec<Row> {
    let mut tx = db.read(deadline()).await.unwrap();
    let rows = tx.all(sql, params).await.unwrap();
    tx.commit().await.unwrap();
    rows
}
async fn write(db: &Db, sql: &'static Sql, params: &[Value]) -> u64 {
    let mut tx = db.write(deadline()).await.unwrap();
    let changed = tx.exec(sql, params).await.unwrap();
    tx.commit().await.unwrap();
    changed
}
static INSERT_ROLE: Sql = Sql::new("INSERT INTO roles(name,created_at) VALUES($1,$2)");
static COUNT_ROLE: Sql = Sql::new("SELECT COUNT(*) FROM roles WHERE name=$1");
static VERSIONS: Sql = Sql::new("SELECT version FROM schema_migrations ORDER BY version");
async fn role_count(db: &Db, name: &str) -> i64 {
    rows(db, &COUNT_ROLE, &[name.into()]).await[0]
        .int(0)
        .unwrap()
}
async fn versions(db: &Db) -> Vec<i64> {
    rows(db, &VERSIONS, &[])
        .await
        .iter()
        .map(|row| row.int(0).unwrap())
        .collect()
}

async fn placeholders_rewrite_and_bind_repeatedly(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    write(&db, &INSERT_ROLE, &["alpha".into(), 7.into()]).await;
    write(&db, &INSERT_ROLE, &["beta".into(), 7.into()]).await;
    // $2 comes first and $1 is bound twice; the quoted '$1' stays a literal.
    static SELECT: Sql = Sql::new(
        "SELECT name, '$1' FROM roles WHERE created_at=$2 AND (name=$1 OR name=$1) ORDER BY name",
    );
    let found = rows(&db, &SELECT, &["beta".into(), 7.into()]).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].text(0).unwrap(), "beta");
    assert_eq!(found[0].text(1).unwrap(), "$1");
    // Postgres-style row locks are accepted everywhere (dropped on SQLite).
    static LOCKED: Sql = Sql::new("SELECT name FROM roles WHERE name=$1 FOR UPDATE");
    let mut tx = db.write(deadline()).await.unwrap();
    let row = tx.one(&LOCKED, &["alpha".into()]).await.unwrap().unwrap();
    assert_eq!(row.text(0).unwrap(), "alpha");
    assert!(
        tx.one(&LOCKED, &["missing".into()])
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
    db.close(deadline()).await.unwrap();
}

async fn values_round_trip(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    // PostgreSQL sessions search pg_catalog first, so new tables name their schema.
    let create = match db.dialect() {
        Dialect::Postgres => {
            "CREATE TABLE public.conformance_values(id BIGINT NOT NULL PRIMARY KEY, t TEXT, i BIGINT)"
        }
        Dialect::Mysql => {
            "CREATE TABLE conformance_values(id BIGINT NOT NULL PRIMARY KEY, t TEXT, i BIGINT) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        }
        Dialect::Sqlite => {
            "CREATE TABLE conformance_values(id BIGINT NOT NULL PRIMARY KEY, t TEXT, i BIGINT)"
        }
    };
    static INSERT: Sql = Sql::new("INSERT INTO conformance_values(id,t,i) VALUES($1,$2,$3)");
    static SELECT: Sql = Sql::new("SELECT t, i FROM conformance_values WHERE id=$1");
    write(&db, sql(create.into()), &[]).await;
    let cases: [(Value, Value); 5] = [
        ("plain".into(), 0.into()),
        ("unicode ✓ ç 🦀".into(), i64::MIN.into()),
        ("".into(), i64::MAX.into()),
        (Value::Null, Value::Null),
        (Some("x").into(), None::<i64>.into()),
    ];
    for (id, (text, int)) in cases.iter().enumerate() {
        let id = id as i64;
        assert_eq!(
            write(&db, &INSERT, &[id.into(), text.clone(), int.clone()]).await,
            1
        );
        let found = rows(&db, &SELECT, &[id.into()]).await;
        assert_eq!(
            found[0].clone().into_values(),
            vec![text.clone(), int.clone()]
        );
    }
    // Binary columns (the embedding cache's vectors) come back byte for byte.
    static INSERT_VECTOR: Sql = Sql::new(
        "INSERT INTO embedding_vectors(space_hash,input_type,input_hash,embedding,tokens,created_at,\
         used_at) VALUES($1,0,'input',$2,NULL,1,1)",
    );
    static SELECT_VECTOR: Sql =
        Sql::new("SELECT embedding, tokens FROM embedding_vectors WHERE space_hash=$1");
    let blobs: [Vec<u8>; 3] = [vec![], vec![0, 0xff, 0x80, 0x3f], (0..=255).collect()];
    for (index, blob) in blobs.iter().enumerate() {
        let space = format!("space-{index}");
        write(
            &db,
            &INSERT_VECTOR,
            &[space.clone().into(), blob.clone().into()],
        )
        .await;
        let found = rows(&db, &SELECT_VECTOR, &[space.into()]).await;
        assert_eq!(found[0].bytes(0).unwrap(), blob.as_slice());
        assert_eq!(found[0].get(1).unwrap(), &Value::Null);
    }
    db.close(deadline()).await.unwrap();
}

async fn commit_failure_is_uncertain(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    let mut tx = db.write(deadline()).await.unwrap();
    tx.exec(&INSERT_ROLE, &["uncertain".into(), 1.into()])
        .await
        .unwrap();
    // Make COMMIT itself fail after it is sent.
    match tx.dialect() {
        Dialect::Sqlite => {
            static DEFER: Sql = Sql::new("PRAGMA defer_foreign_keys=ON");
            static ORPHAN: Sql =
                Sql::new("INSERT INTO role_permissions(role,action) VALUES('absent','x')");
            tx.exec(&DEFER, &[]).await.unwrap();
            tx.exec(&ORPHAN, &[]).await.unwrap();
        }
        // The server drops the idle session, so COMMIT goes out on a dead connection.
        Dialect::Postgres => {
            static IDLE: Sql = Sql::new("SET idle_in_transaction_session_timeout = 500");
            tx.exec(&IDLE, &[]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        Dialect::Mysql => {
            static IDLE: Sql = Sql::new("SET SESSION wait_timeout = 1");
            tx.exec(&IDLE, &[]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2500)).await;
        }
    }
    let error = tx.commit().await.unwrap_err();
    assert_eq!(error.code, "outcome_uncertain");
    assert_eq!(error.status().as_u16(), 503);
    // The store keeps working and the failed transaction left nothing behind.
    assert_eq!(role_count(&db, "uncertain").await, 0);
    write(&db, &INSERT_ROLE, &["after".into(), 1.into()]).await;
    assert_eq!(role_count(&db, "after").await, 1);
    db.close(deadline()).await.unwrap();
}

async fn deadline_before_commit_writes_nothing(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    let mut tx = db
        .write(Instant::now() + Duration::from_millis(300))
        .await
        .unwrap();
    tx.exec(&INSERT_ROLE, &["late".into(), 1.into()])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let error = tx.one(&COUNT_ROLE, &["late".into()]).await.unwrap_err();
    assert_eq!(error.code, "deadline");
    assert_eq!(error.status().as_u16(), 503);
    assert_eq!(tx.commit().await.unwrap_err().code, "storage");
    assert_eq!(role_count(&db, "late").await, 0);
    db.close(deadline()).await.unwrap();
}

async fn duplicate_key_is_a_conflict(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    let mut tx = db.write(deadline()).await.unwrap();
    let error = tx
        .exec(&INSERT_ROLE, &["admin".into(), 1.into()])
        .await
        .unwrap_err();
    assert_eq!((error.code, error.status().as_u16()), ("duplicate", 409));
    drop(tx);
    write(&db, &INSERT_ROLE, &["fresh".into(), 1.into()]).await;
    db.close(deadline()).await.unwrap();
}

async fn concurrent_startup_migrates_once(backend: Backend) {
    let harness = Arc::new(backend.start().await);
    let starters = (0..3).map(|_| {
        let harness = harness.clone();
        tokio::spawn(async move { harness.open().await })
    });
    let mut dbs = Vec::new();
    for starter in starters {
        dbs.push(starter.await.unwrap().unwrap());
    }
    assert_eq!(versions(&dbs[0]).await, (1..=LATEST).collect::<Vec<_>>());
    assert_eq!(role_count(&dbs[1], "admin").await, 1);
    for db in dbs {
        db.close(deadline()).await.unwrap();
    }
}

async fn fresh_install_records_every_migration(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    assert_eq!(versions(&db).await, (1..=LATEST).collect::<Vec<_>>());
    static META: Sql = Sql::new("SELECT format, epoch FROM schema_meta");
    let meta = rows(&db, &META, &[]).await;
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].text(0).unwrap(), SchemaVersion::FORMAT);
    assert_eq!(meta[0].int(1).unwrap(), SchemaVersion::EPOCH);
    for table in TABLES {
        rows(
            &db,
            sql(format!("SELECT COUNT(*) FROM {}", table.name())),
            &[],
        )
        .await;
    }
    db.close(deadline()).await.unwrap();
}

async fn pre_ledger_database_is_refused(backend: Backend) {
    let harness = backend.start().await;
    // Broker tables without the migration ledger are not adopted.
    let db = harness.open().await.unwrap();
    static DROP_LEDGER: Sql = Sql::new("DROP TABLE schema_migrations");
    write(&db, &DROP_LEDGER, &[]).await;
    db.close(deadline()).await.unwrap();
    assert_eq!(harness.open().await.unwrap_err().code, "schema_unsupported");
}

async fn newer_database_is_refused(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    static RECORD: Sql = Sql::new("INSERT INTO schema_migrations(version,applied_at) VALUES($1,0)");
    write(&db, &RECORD, &[(LATEST + 1).into()]).await;
    db.close(deadline()).await.unwrap();
    assert_eq!(harness.open().await.unwrap_err().code, "schema_too_new");
}

/// An early return drops its transaction: it rolls back and the connection goes back to the
/// pool, so failing requests never force new connections.
async fn dropped_transactions_roll_back_and_keep_their_connection(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    static SESSION: [Sql; 3] = [
        Sql::new("SELECT pg_backend_pid()"),
        Sql::new("SELECT CAST(CONNECTION_ID() AS SIGNED)"),
        Sql::new("SELECT 0"),
    ];
    let session = &SESSION[match db.dialect() {
        Dialect::Postgres => 0,
        Dialect::Mysql => 1,
        Dialect::Sqlite => 2,
    }];
    let mut sessions = std::collections::HashSet::new();
    for _ in 0..12 {
        let mut tx = db.write(deadline()).await.unwrap();
        let row = tx.one(session, &[]).await.unwrap().unwrap();
        sessions.insert(row.int(0).unwrap());
        tx.exec(&INSERT_ROLE, &["dropped".into(), 1.into()])
            .await
            .unwrap();
        drop(tx);
        // A failed statement aborts the transaction; dropping it still rolls back.
        let mut tx = db.write(deadline()).await.unwrap();
        tx.exec(&INSERT_ROLE, &["admin".into(), 1.into()])
            .await
            .unwrap_err();
        drop(tx);
        let mut read = db.read(deadline()).await.unwrap();
        read.one(&COUNT_ROLE, &["dropped".into()]).await.unwrap();
        drop(read);
    }
    assert_eq!(role_count(&db, "dropped").await, 0);
    // The pool holds at most four connections; closing each dropped one would open dozens.
    assert!(sessions.len() <= 4, "{} connections", sessions.len());
    write(&db, &INSERT_ROLE, &["kept".into(), 1.into()]).await;
    assert_eq!(role_count(&db, "kept").await, 1);
    db.close(deadline()).await.unwrap();
}

/// A read is one snapshot (a grant policy compiled from it is never torn), and an open read
/// does not block a writer.
async fn reads_are_one_snapshot_and_never_block_writers(backend: Backend) {
    let harness = backend.start().await;
    let db = harness.open().await.unwrap();
    let mut read = db.read(deadline()).await.unwrap();
    assert_eq!(
        read.one(&COUNT_ROLE, &["later".into()])
            .await
            .unwrap()
            .unwrap()
            .int(0)
            .unwrap(),
        0
    );
    // The open snapshot does not hold the write connection.
    write(&db, &INSERT_ROLE, &["later".into(), 1.into()]).await;
    assert_eq!(
        read.one(&COUNT_ROLE, &["later".into()])
            .await
            .unwrap()
            .unwrap()
            .int(0)
            .unwrap(),
        0
    );
    read.commit().await.unwrap();
    assert_eq!(role_count(&db, "later").await, 1);
    static WRITE_IN_READ: Sql = Sql::new("DELETE FROM roles WHERE name='later'");
    let mut read = db.read(deadline()).await.unwrap();
    assert!(read.exec(&WRITE_IN_READ, &[]).await.is_err());
    drop(read);
    db.close(deadline()).await.unwrap();
    assert_eq!(db.write(deadline()).await.unwrap_err().code, "closed");
}

// SQLite-only behaviour.

async fn sqlite() -> (Harness, Arc<Db>) {
    let harness = Backend::Sqlite.start().await;
    let db = Arc::new(harness.open().await.unwrap());
    (harness, db)
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let (harness, db) = sqlite().await;
    write(&db, &INSERT_ROLE, &["private".into(), 1.into()]).await;
    let path = harness.sqlite_path();
    for suffix in ["", "-wal", "-shm"] {
        let file = format!("{}{suffix}", path.display());
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
    // The missing parent directory was created private too.
    let parent = std::fs::metadata(path.parent().unwrap()).unwrap();
    assert_eq!(parent.permissions().mode() & 0o777, 0o700);
    db.close(deadline()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_cancelled_statement_is_interrupted_and_rolled_back() {
    let (_harness, db) = sqlite().await;
    static LONG: Sql = Sql::new(
        "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1000000000) SELECT sum(x) FROM n",
    );
    let started = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn({
        let (db, started) = (db.clone(), started.clone());
        async move {
            let mut tx = db.write(deadline()).await.unwrap();
            tx.exec(&INSERT_ROLE, &["cancelled".into(), 1.into()])
                .await
                .unwrap();
            started.store(true, Ordering::Release);
            let _ = tx.one(&LONG, &[]).await;
            tx.commit().await
        }
    });
    while !started.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let start = Instant::now();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(role_count(&db, "cancelled").await, 0);
    write(&db, &INSERT_ROLE, &["next".into(), 1.into()]).await;
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "the interrupt must stop the native statement"
    );
    // An expired statement is interrupted the same way and reports `deadline`.
    let mut tx = db
        .write(Instant::now() + Duration::from_millis(100))
        .await
        .unwrap();
    assert_eq!(tx.one(&LONG, &[]).await.unwrap_err().code, "deadline");
    drop(tx);
    write(&db, &INSERT_ROLE, &["after-deadline".into(), 1.into()]).await;
    db.close(deadline()).await.unwrap();
}
