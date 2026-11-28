use broker_control::{ControlError, PostgresControlStore};
use broker_test_support::postgres as support;
use sqlx_core::{connection::Connection, executor::Executor};
use std::time::Instant;
use support::{Fixture, deadline, digester};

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
#[tokio::test]
#[ignore = "owned Docker PostgreSQL TLS fixture; explicit resource window"]
async fn postgres_runtime_contract() {
    let start = Instant::now();
    let fixture = Fixture::new(true).await;
    fresh_bootstrap_seeds_and_concurrent_open(&fixture).await;
    structural_rejection_is_atomic(&fixture).await;
    tls_rejects_downgrade_wrong_ca_host_and_auth(&fixture).await;
    drop(fixture);
    eprintln!(
        "PostgreSQL TLS F1-F9 completed and owned containers removed in {:?}",
        start.elapsed()
    );
}
