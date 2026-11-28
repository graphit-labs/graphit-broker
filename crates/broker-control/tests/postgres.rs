use broker_control::{ControlError, FlowContinuation, OidcFlow, PostgresControlStore};
use broker_security::TokenKind;
use broker_test_support::postgres as support;
use sqlx_core::{connection::Connection, executor::Executor};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use support::{Fixture, deadline, digester, limits};

fn flow(seconds: u64) -> OidcFlow {
    OidcFlow::new(
        "internal-nonce".into(),
        "a".repeat(43),
        FlowContinuation::OAuth {
            provider_id: "provider".into(),
            request_id: "request".into(),
        },
        SystemTime::now() + Duration::from_secs(seconds),
        limits(),
    )
    .unwrap()
}
fn hash(state: &[u8]) -> String {
    digester()
        .token(TokenKind::OidcFlowState, state)
        .unwrap()
        .to_sql_hex()
}
async fn count(c: &mut sqlx_postgres::PgConnection) -> i64 {
    sqlx_core::query_scalar::query_scalar("SELECT count(*) FROM public.oidc_flows")
        .fetch_one(c)
        .await
        .unwrap()
}
async fn snapshot(c: &mut sqlx_postgres::PgConnection) -> String {
    sqlx_core::query_scalar::query_scalar("SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(c) ORDER BY oid) FROM pg_class c WHERE relnamespace='public'::regnamespace),(SELECT jsonb_agg(to_jsonb(a) ORDER BY attrelid,attnum) FROM pg_attribute a WHERE attrelid IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace)),(SELECT jsonb_agg(to_jsonb(c) ORDER BY oid) FROM pg_constraint c WHERE connamespace='public'::regnamespace),(SELECT jsonb_agg(to_jsonb(i) ORDER BY indexrelid) FROM pg_index i WHERE indrelid IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace)),(SELECT jsonb_agg(to_jsonb(t) ORDER BY oid) FROM pg_trigger t WHERE tgrelid IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace)),(SELECT jsonb_agg(to_jsonb(r) ORDER BY oid) FROM pg_rewrite r WHERE ev_class IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace)),(SELECT jsonb_agg(to_jsonb(r) ORDER BY name) FROM public.roles r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY role,action) FROM public.role_permissions r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM public.resource_acl_state r))::text").fetch_one(c).await.unwrap()
}
async fn fresh_bootstrap_seeds_and_concurrent_open(f: &Fixture) {
    let mut c = f.connection().await;
    c.execute("ALTER ROLE postgres SET default_transaction_isolation='repeatable read'")
        .await
        .unwrap();
    c.close().await.unwrap();
    let (a, b) = tokio::join!(f.open(2), f.open(2));
    let mut c = f.connection().await;
    let tables: i64 = sqlx_core::query_scalar::query_scalar(
        "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r'",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(tables, 26, "PG_TABLE_ORACLE");
    let (admin,user):(i64,i64)=sqlx_core::query_as::query_as("SELECT (SELECT count(*) FROM role_permissions WHERE role='admin'),(SELECT count(*) FROM role_permissions WHERE role='user')").fetch_one(&mut c).await.unwrap();
    assert_eq!((admin, user), (9, 2));
    let version: (String, i64) =
        sqlx_core::query_as::query_as("SELECT format,epoch FROM schema_meta WHERE id=1")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(version, ("rust-broker-v1".into(), 2));
    let stamp: i64 =
        sqlx_core::query_scalar::query_scalar("SELECT created_at FROM roles WHERE name='admin'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    c.execute("INSERT INTO roles VALUES('custom',777); INSERT INTO role_permissions VALUES('custom','custom_action'); UPDATE resource_acl_state SET revision=42,updated_at=888; DELETE FROM role_permissions WHERE role='user'").await.unwrap();
    a.shutdown(deadline()).await.unwrap();
    b.shutdown(deadline()).await.unwrap();
    let reopened = f.open(1).await;
    assert_eq!(
        sqlx_core::query_scalar::query_scalar::<_, i64>(
            "SELECT created_at FROM roles WHERE name='admin'"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        stamp
    );
    assert_eq!(
        sqlx_core::query_scalar::query_scalar::<_, i64>(
            "SELECT count(*) FROM role_permissions WHERE role='user'"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        2
    );
    assert_eq!(
        sqlx_core::query_as::query_as::<_, (i64, i64)>(
            "SELECT revision,updated_at FROM resource_acl_state"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        (42, 888)
    );
    assert_eq!(
        sqlx_core::query_scalar::query_scalar::<_, i64>(
            "SELECT created_at FROM roles WHERE name='custom'"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        777
    );
    // A child FK in another schema induces a real seed DELETE error after structural validation.
    c.execute("CREATE SCHEMA fault; CREATE TABLE fault.reference(role text,action text,FOREIGN KEY(role,action) REFERENCES public.role_permissions(role,action)); INSERT INTO fault.reference VALUES('admin','session.read')").await.unwrap();
    let before = snapshot(&mut c).await;
    assert!(matches!(
        PostgresControlStore::open(f.config(1), digester(), deadline()).await,
        Err(ControlError::Storage)
    ));
    assert_eq!(snapshot(&mut c).await, before);
    c.execute("DROP SCHEMA fault CASCADE").await.unwrap();
    reopened.shutdown(deadline()).await.unwrap();
    c.close().await.unwrap();
}
async fn structural_rejection_is_atomic(f: &Fixture) {
    // Only the migration ledger, or before it the table set and SchemaVersion row, are checked.
    for mutation in [
        "INSERT INTO public.schema_migrations VALUES(99,0)",
        "DROP TABLE public.schema_migrations; UPDATE schema_meta SET epoch=3",
        "DROP TABLE public.schema_migrations; UPDATE schema_meta SET epoch=1",
        "DROP TABLE public.schema_migrations; DELETE FROM schema_meta",
        "DROP TABLE public.schema_migrations; DROP TABLE public.oidc_flows",
    ] {
        f.reset().await;
        let store = f.open(1).await;
        store.shutdown(deadline()).await.unwrap();
        let mut c = f.connection().await;
        sqlx_core::raw_sql::raw_sql(mutation)
            .execute(&mut c)
            .await
            .unwrap();
        let before = snapshot(&mut c).await;
        assert!(
            matches!(
                PostgresControlStore::open(f.config(1), digester(), deadline()).await,
                Err(ControlError::SchemaRejected)
            ),
            "structural rejection: {mutation}"
        );
        assert_eq!(snapshot(&mut c).await, before, "no public repair");
        c.close().await.unwrap();
    }
    f.reset().await;
    // Real DDL event fault: after several public tables exist, fail the next create.
    let mut c = f.connection().await;
    c.execute("CREATE SCHEMA fault; CREATE FUNCTION fault.fail_ddl() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace AND relname='roles') THEN RAISE EXCEPTION 'fixture ddl failure'; END IF; END $$; CREATE EVENT TRIGGER bootstrap_fault ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION fault.fail_ddl()").await.unwrap();
    assert!(matches!(
        PostgresControlStore::open(f.config(1), digester(), deadline()).await,
        Err(ControlError::Storage)
    ));
    assert_eq!(
        sqlx_core::query_scalar::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        0
    );
    c.execute("DROP EVENT TRIGGER bootstrap_fault; DROP SCHEMA fault CASCADE")
        .await
        .unwrap();
    c.close().await.unwrap();
    let good = f.open(1).await;
    good.shutdown(deadline()).await.unwrap();
}
async fn tls_rejects_downgrade_wrong_ca_host_and_auth(f: &Fixture) {
    for config in [
        f.config_fields("localhost", "ephemeral-fixture", f.ca.clone(), 1),
        f.config_fields("127.0.0.1", "wrong-password", f.ca.clone(), 1),
        f.config_fields(
            "127.0.0.1",
            "ephemeral-fixture",
            rcgen::CertificateParams::new(Vec::<String>::new())
                .unwrap()
                .self_signed(&rcgen::KeyPair::generate().unwrap())
                .unwrap()
                .pem()
                .into_bytes(),
            1,
        ),
    ] {
        assert!(matches!(
            PostgresControlStore::open(config, digester(), deadline()).await,
            Err(ControlError::Connection)
        ));
    }
    let plain = Fixture::new(false).await;
    assert!(matches!(
        PostgresControlStore::open(plain.config(1), digester(), deadline()).await,
        Err(ControlError::Connection)
    ));
}
async fn flow_domains_concurrency_and_corruption(f: &Fixture) {
    f.reset().await;
    let store = f.open(2).await;
    let mut c = f.connection().await;
    let state = b"raw-state-private";
    let binding = b"raw-binding-private";
    store
        .save_flow(state, binding, flow(60), deadline())
        .await
        .unwrap();
    let row: (String, String, String) = sqlx_core::query_as::query_as(
        "SELECT state_hash,browser_binding_hash,nonce FROM oidc_flows",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(row.0, hash(state));
    assert_eq!(
        row.1,
        digester()
            .token(TokenKind::OidcBrowserBinding, binding)
            .unwrap()
            .to_sql_hex()
    );
    assert_ne!(row.0, row.1);
    let before: String =
        sqlx_core::query_scalar::query_scalar("SELECT row_to_json(f)::text FROM oidc_flows f")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(!before.contains("raw-state-private") && !before.contains("raw-binding-private"));
    assert!(matches!(
        store.save_flow(state, binding, flow(40), deadline()).await,
        Err(ControlError::FlowExists)
    ));
    assert!(matches!(
        store.consume_flow(state, b"wrong", deadline()).await,
        Err(ControlError::Unavailable)
    ));
    assert_eq!(
        sqlx_core::query_scalar::query_scalar::<_, String>(
            "SELECT row_to_json(f)::text FROM oidc_flows f"
        )
        .fetch_one(&mut c)
        .await
        .unwrap(),
        before
    );
    let (a, b) = tokio::join!(
        store.consume_flow(state, binding, deadline()),
        store.consume_flow(state, binding, deadline())
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert!(
        matches!(a, Err(ControlError::Unavailable)) || matches!(b, Err(ControlError::Unavailable))
    );
    assert_eq!(count(&mut c).await, 0);
    for mutation in [
        "nonce=''",
        "pkce_verifier='bad'",
        "purpose='other'",
        "continuation_json='{}'",
        "continuation_json='{\"provider_id\":\"p\",\"request_id\":\"r\",\"extra\":1}'",
        "created_at=expires_at+1",
        "created_at=expires_at-600000001",
        "created_at=expires_at-1",
        "continuation_json=repeat('x',10000)",
    ] {
        store
            .save_flow(state, binding, flow(60), deadline())
            .await
            .unwrap();
        let statement = format!("UPDATE oidc_flows SET {mutation}");
        sqlx_core::raw_sql::raw_sql(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&mut c)
            .await
            .unwrap();
        let before: String =
            sqlx_core::query_scalar::query_scalar("SELECT row_to_json(f)::text FROM oidc_flows f")
                .fetch_one(&mut c)
                .await
                .unwrap();
        assert!(
            matches!(
                store.consume_flow(state, binding, deadline()).await,
                Err(ControlError::CorruptFlow)
            ),
            "corruption {mutation}"
        );
        assert_eq!(
            sqlx_core::query_scalar::query_scalar::<_, String>(
                "SELECT row_to_json(f)::text FROM oidc_flows f"
            )
            .fetch_one(&mut c)
            .await
            .unwrap(),
            before
        );
        c.execute("DELETE FROM oidc_flows").await.unwrap();
    }
    assert!(matches!(
        store.save_flow(b"", binding, flow(60), deadline()).await,
        Err(ControlError::InvalidFlow)
    ));
    assert!(matches!(
        store.save_flow(state, binding, flow(601), deadline()).await,
        Err(ControlError::InvalidFlow)
    ));
    for expired in [false, true] {
        store
            .save_flow(state, binding, flow(60), deadline())
            .await
            .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        sqlx_core::query::query("UPDATE oidc_flows SET created_at=$1,expires_at=$2")
            .bind(now - 2000)
            .bind(if expired { now - 1 } else { now })
            .execute(&mut c)
            .await
            .unwrap();
        assert!(matches!(
            store.consume_flow(state, b"wrong", deadline()).await,
            Err(ControlError::Unavailable)
        ));
        assert_eq!(count(&mut c).await, 1);
        assert!(matches!(
            store.consume_flow(state, binding, deadline()).await,
            Err(ControlError::Expired)
        ));
        assert_eq!(count(&mut c).await, 0);
    }
    store
        .save_flow(state, binding, flow(1), deadline())
        .await
        .unwrap();
    let mut lock = c.begin().await.unwrap();
    lock.execute("SELECT * FROM oidc_flows FOR UPDATE")
        .await
        .unwrap();
    let release = async {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        lock.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(store.consume_flow(state, binding, deadline()), release);
    assert!(matches!(result, Err(ControlError::Expired)));
    assert_eq!(count(&mut c).await, 0);
    store.shutdown(deadline()).await.unwrap();
    c.close().await.unwrap();
}
async fn wait_for_query(c: &mut sqlx_postgres::PgConnection, needle: &str) {
    let end = deadline();
    loop {
        let n:i64=sqlx_core::query_scalar::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name='graphit-broker-rust-control' AND state='active' AND query LIKE $1").bind(format!("%{needle}%")).fetch_one(&mut *c).await.unwrap();
        if n > 0 {
            return;
        }
        assert!(Instant::now() < end, "real SQL did not reach wait point");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn transaction_fault_cancel_commit_uncertainty_and_shutdown(f: &Fixture) {
    f.reset().await;
    let store = Arc::new(f.open(1).await);
    let mut c = f.connection().await;
    c.execute("CREATE FUNCTION public.suppress_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; CREATE TRIGGER suppress_insert BEFORE INSERT ON oidc_flows FOR EACH ROW EXECUTE FUNCTION public.suppress_insert()").await.unwrap();
    assert!(matches!(
        store
            .save_flow(b"suppressed", b"binding", flow(60), deadline())
            .await,
        Err(ControlError::Storage)
    ));
    assert_eq!(count(&mut c).await, 0);
    c.execute("DROP TRIGGER suppress_insert ON oidc_flows; DROP FUNCTION public.suppress_insert()")
        .await
        .unwrap();
    let state = b"fault-state";
    let binding = b"binding";
    store
        .save_flow(state, binding, flow(60), deadline())
        .await
        .unwrap();
    c.execute("CREATE FUNCTION public.fail_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'real sql fault'; END $$; CREATE TRIGGER fail_delete BEFORE DELETE ON oidc_flows FOR EACH ROW EXECUTE FUNCTION public.fail_delete()").await.unwrap();
    assert!(matches!(
        store.consume_flow(state, binding, deadline()).await,
        Err(ControlError::Storage)
    ));
    assert_eq!(count(&mut c).await, 1);
    c.execute("DROP TRIGGER fail_delete ON oidc_flows; DROP FUNCTION public.fail_delete()")
        .await
        .unwrap();
    let mut lock = c.begin().await.unwrap();
    lock.execute("SELECT * FROM oidc_flows FOR UPDATE")
        .await
        .unwrap();
    let s = store.clone();
    let task = tokio::spawn(async move { s.consume_flow(state, binding, deadline()).await });
    let mut monitor = f.connection().await;
    wait_for_query(&mut monitor, "FOR UPDATE").await;
    assert!(matches!(
        store
            .consume_flow(
                b"other",
                binding,
                Instant::now() + Duration::from_millis(60)
            )
            .await,
        Err(ControlError::Deadline)
    ));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    lock.commit().await.unwrap();
    assert_eq!(count(&mut c).await, 1);
    assert!(store.consume_flow(state, binding, deadline()).await.is_ok());
    assert!(matches!(
        store
            .save_flow(
                state,
                binding,
                flow(60),
                Instant::now() - Duration::from_millis(1)
            )
            .await,
        Err(ControlError::Deadline)
    ));
    // BEFORE INSERT wait proves deadline before COMMIT rolls back a save.
    c.execute("CREATE FUNCTION public.wait_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.4); RETURN NEW; END $$; CREATE TRIGGER wait_insert BEFORE INSERT ON oidc_flows FOR EACH ROW EXECUTE FUNCTION public.wait_insert()").await.unwrap();
    assert!(matches!(
        store
            .save_flow(
                state,
                binding,
                flow(60),
                Instant::now() + Duration::from_millis(100)
            )
            .await,
        Err(ControlError::Deadline)
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(count(&mut c).await, 0);
    c.execute("DROP TRIGGER wait_insert ON oidc_flows; DROP FUNCTION public.wait_insert()")
        .await
        .unwrap();
    // Deferred triggers execute during actual COMMIT, not a mock phase.
    for event in ["INSERT", "DELETE"] {
        store
            .save_flow(b"warm", binding, flow(60), deadline())
            .await
            .unwrap();
        store
            .consume_flow(b"warm", binding, deadline())
            .await
            .unwrap();
        if event == "DELETE" {
            store
                .save_flow(state, binding, flow(60), deadline())
                .await
                .unwrap();
        }
        c.execute("CREATE FUNCTION public.wait_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.0); RETURN NULL; END $$").await.unwrap();
        let statement = format!(
            "CREATE CONSTRAINT TRIGGER wait_commit AFTER {event} ON oidc_flows DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.wait_commit()"
        );
        sqlx_core::raw_sql::raw_sql(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&mut c)
            .await
            .unwrap();
        let result = if event == "INSERT" {
            store
                .save_flow(
                    state,
                    binding,
                    flow(60),
                    Instant::now() + Duration::from_millis(300),
                )
                .await
        } else {
            store
                .consume_flow(state, binding, Instant::now() + Duration::from_millis(300))
                .await
                .map(|_| ())
        };
        assert!(
            matches!(result, Err(ControlError::OutcomeUncertain)),
            "actual {event} commit must be uncertain: {result:?}"
        );
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            count(&mut c).await,
            if event == "INSERT" { 1 } else { 0 },
            "observed eventual real DB result; caller did not replay"
        );
        c.execute("DROP TRIGGER wait_commit ON oidc_flows; DROP FUNCTION public.wait_commit()")
            .await
            .unwrap();
        if event == "INSERT" {
            store
                .consume_flow(state, binding, deadline())
                .await
                .unwrap();
        }
    }
    // A real server disconnect during COMMIT is uncertain too, even when the
    // fixture later confirms rollback. The public API cannot infer that outcome.
    for deleting in [false, true] {
        store
            .save_flow(b"warm", binding, flow(60), deadline())
            .await
            .unwrap();
        store
            .consume_flow(b"warm", binding, deadline())
            .await
            .unwrap();
        if deleting {
            store
                .save_flow(state, binding, flow(60), deadline())
                .await
                .unwrap();
        }
        c.execute("CREATE FUNCTION public.disconnect_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NULL; END $$").await.unwrap();
        let ddl = if deleting {
            "CREATE CONSTRAINT TRIGGER disconnect_commit AFTER DELETE ON oidc_flows DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.disconnect_commit()"
        } else {
            "CREATE CONSTRAINT TRIGGER disconnect_commit AFTER INSERT ON oidc_flows DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.disconnect_commit()"
        };
        c.execute(ddl).await.unwrap();
        let s = store.clone();
        let task = tokio::spawn(async move {
            if deleting {
                s.consume_flow(state, binding, deadline()).await.map(|_| ())
            } else {
                s.save_flow(state, binding, flow(60), deadline()).await
            }
        });
        wait_for_query(&mut monitor, "COMMIT").await;
        let killed: Vec<bool> = sqlx_core::query_scalar::query_scalar("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='graphit-broker-rust-control' AND query='COMMIT' AND state='active'").fetch_all(&mut monitor).await.unwrap();
        assert_eq!(killed, vec![true]);
        assert!(matches!(
            task.await.unwrap(),
            Err(ControlError::OutcomeUncertain)
        ));
        assert_eq!(count(&mut c).await, if deleting { 1 } else { 0 });
        c.execute("DROP TRIGGER disconnect_commit ON oidc_flows; DROP FUNCTION public.disconnect_commit()").await.unwrap();
        if deleting {
            store
                .consume_flow(state, binding, deadline())
                .await
                .unwrap();
        }
    }
    // Observe isolation inside a real write and require a confirmed deferred commit.
    c.execute("CREATE FUNCTION public.check_isolation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF current_setting('transaction_isolation')!='read committed' THEN RAISE EXCEPTION 'wrong isolation'; END IF; RETURN NEW; END $$; CREATE TRIGGER check_isolation BEFORE INSERT ON oidc_flows FOR EACH ROW EXECUTE FUNCTION public.check_isolation()").await.unwrap();
    store
        .save_flow(b"isolation", binding, flow(60), deadline())
        .await
        .unwrap();
    store
        .consume_flow(b"isolation", binding, deadline())
        .await
        .unwrap();
    c.execute("DROP TRIGGER check_isolation ON oidc_flows; DROP FUNCTION public.check_isolation(); CREATE FUNCTION public.confirmed_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.05); RETURN NULL; END $$; CREATE CONSTRAINT TRIGGER confirmed_commit AFTER INSERT ON oidc_flows DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.confirmed_commit()").await.unwrap();
    store
        .save_flow(b"confirmed", binding, flow(60), deadline())
        .await
        .unwrap();
    store
        .consume_flow(b"confirmed", binding, deadline())
        .await
        .unwrap();
    c.execute(
        "DROP TRIGGER confirmed_commit ON oidc_flows; DROP FUNCTION public.confirmed_commit()",
    )
    .await
    .unwrap();
    // Isolation is explicit even for a role whose default is REPEATABLE READ.
    store
        .save_flow(state, binding, flow(60), deadline())
        .await
        .unwrap();
    let mut lock = c.begin().await.unwrap();
    lock.execute("SELECT * FROM oidc_flows FOR UPDATE")
        .await
        .unwrap();
    let s = store.clone();
    let task = tokio::spawn(async move {
        s.consume_flow(state, binding, Instant::now() + Duration::from_millis(500))
            .await
    });
    wait_for_query(&mut monitor, "FOR UPDATE").await;
    assert!(matches!(
        store
            .shutdown(Instant::now() + Duration::from_millis(40))
            .await,
        Err(ControlError::Deadline)
    ));
    assert!(matches!(
        store.consume_flow(b"new", binding, deadline()).await,
        Err(ControlError::Closed)
    ));
    assert!(matches!(task.await.unwrap(), Err(ControlError::Deadline)));
    lock.commit().await.unwrap();
    assert_eq!(count(&mut c).await, 1);
    store.shutdown(deadline()).await.unwrap();
    monitor.close().await.unwrap();
    c.close().await.unwrap();
}
#[tokio::test]
#[ignore = "owned Docker PostgreSQL TLS fixture; explicit resource window"]
async fn postgres_runtime_contract() {
    let start = Instant::now();
    let fixture = Fixture::new(true).await;
    fresh_bootstrap_seeds_and_concurrent_open(&fixture).await;
    structural_rejection_is_atomic(&fixture).await;
    tls_rejects_downgrade_wrong_ca_host_and_auth(&fixture).await;
    flow_domains_concurrency_and_corruption(&fixture).await;
    transaction_fault_cancel_commit_uncertainty_and_shutdown(&fixture).await;
    drop(fixture);
    eprintln!(
        "PostgreSQL TLS F1-F9 completed and owned containers removed in {:?}",
        start.elapsed()
    );
}
