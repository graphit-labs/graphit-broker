use broker_control::{
    FlowLimits, SqliteControlConfig, SqliteControlError as Error, SqliteControlStore,
};
use broker_security::{CredentialDigester, DigestLimits};
use rusqlite::Connection;
use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
fn n(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
fn limits() -> FlowLimits {
    FlowLimits {
        provider_bytes: n(128),
        request_bytes: n(256),
        continuation_bytes: n(1024),
    }
}
fn config(path: &Path) -> SqliteControlConfig {
    SqliteControlConfig::new(
        path.into(),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
        limits(),
    )
    .unwrap()
}
fn digester() -> CredentialDigester {
    CredentialDigester::new(
        Zeroizing::new(
            b"SQLite-contract-fixture-pepper-32"
                .to_vec()
                .into_boxed_slice(),
        ),
        DigestLimits::new(n(256), n(8192), n(256), n(512), n(256)).unwrap(),
    )
    .unwrap()
}
async fn open(path: &Path) -> SqliteControlStore {
    SqliteControlStore::open(config(path), digester(), deadline())
        .await
        .unwrap()
}
fn location() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("private").join("broker.db");
    (temp, path)
}

#[test]
fn explicit_configuration_has_no_memory_uri_or_budget_default() {
    for path in ["", ":memory:", "file:db?mode=memory"] {
        assert_eq!(
            SqliteControlConfig::new(
                path.into(),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                limits()
            )
            .unwrap_err(),
            Error::Configuration
        );
    }
    assert_eq!(
        SqliteControlConfig::new(
            "db".into(),
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(1),
            limits()
        )
        .unwrap_err(),
        Error::Configuration
    );
}

#[tokio::test]
async fn sqlite_private_bootstrap_and_reopen() {
    let (_temp, path) = location();
    let store = open(&path).await;
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        26
    );
    assert_eq!(
        db.query_row::<(String, i64), _, _>("SELECT format,epoch FROM schema_meta", [], |r| Ok((
            r.get(0)?,
            r.get(1)?
        )))
        .unwrap(),
        ("rust-broker-v1".into(), 2)
    );
    assert_eq!(
        db.query_row::<String, _, _>("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap(),
        "wal"
    );
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM role_permissions WHERE role='admin'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        9
    );
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM role_permissions WHERE role='user'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT revision FROM resource_acl_state WHERE id=1",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        1
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for file in [
            &path,
            path.with_file_name("broker.db-wal").as_path(),
            path.with_file_name("broker.db-shm").as_path(),
        ] {
            let m = std::fs::metadata(file).unwrap();
            assert_eq!(m.mode() & 0o7777, 0o600);
        }
    }
    drop(db);
    store.shutdown(deadline()).await.unwrap();
    let store = open(&path).await;
    store.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn sqlite_newer_or_unrecognised_schema_is_refused_without_reset() {
    for mutation in [
        "INSERT INTO schema_migrations(version,applied_at) VALUES(99,0)",
        "DROP TABLE schema_migrations; UPDATE schema_meta SET epoch=3",
        "DROP TABLE schema_migrations; UPDATE schema_meta SET format='foreign-format'",
        "DROP TABLE schema_migrations; UPDATE schema_meta SET epoch=1",
        "DROP TABLE schema_migrations; DELETE FROM schema_meta",
        "DROP TABLE schema_migrations; DROP TABLE embedding_cache",
    ] {
        let (_temp, path) = location();
        let store = open(&path).await;
        store.shutdown(deadline()).await.unwrap();
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "foreign_keys", "OFF").unwrap();
        db.execute_batch(mutation).unwrap();
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))
            .unwrap();
        drop(db);
        assert_eq!(
            SqliteControlStore::open(config(&path), digester(), deadline())
                .await
                .unwrap_err(),
            Error::SchemaRejected,
            "mutation {mutation}"
        );
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row::<i64, _, _>("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))
                .unwrap(),
            count
        );
        assert!(path.exists());
    }
}
