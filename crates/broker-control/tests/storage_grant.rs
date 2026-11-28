//! `Control::storage_grant` and `Control::hub_access` over the literal Hub selectors.
use broker_control::{Module, StorageOperation as Op, StorageScope};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, B, Fixture, rule},
};
use serde_json::{Value, json};

backend_test!(
    project_scopes_reach_their_module_roots,
    operations_and_prefix_templates_narrow_the_grant,
    user_memory_is_namespaced_by_the_caller,
    the_global_hub_needs_hub_and_one_route,
    hub_discovery_lists_selectors_and_routes,
);

fn storage(id: &str, who: &str, caps: &[&str], projects: &[&str], extra: Value) -> Value {
    let mut value = rule(id, "user", who, caps, projects);
    for (key, v) in extra.as_object().into_iter().flatten() {
        value[key] = v.clone();
    }
    value
}

async fn project_scopes_reach_their_module_roots(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    f.grants(&[storage("s", "alice", &["s3"], &[A], json!({}))])
        .await;
    let hub = f
        .control
        .storage_grant(
            &alice,
            &StorageScope::project(A, Module::Hub).unwrap(),
            "default",
        )
        .await
        .unwrap();
    assert_eq!(hub.route, "default");
    assert_eq!(hub.subject, "local|alice-subject");
    assert_eq!(
        hub.prefixes(Op::Read),
        [
            format!("v1/projects/{A}/artifacts"),
            format!("v1/projects/{A}/hub/events"),
            format!("v1/projects/{A}/hub/metadata"),
            format!("v1/projects/{A}/registry"),
        ]
    );
    let task = f
        .control
        .storage_grant(
            &alice,
            &StorageScope::project(A, Module::Task).unwrap(),
            "default",
        )
        .await
        .unwrap();
    assert_eq!(
        task.prefixes(Op::Delete),
        [format!("v1/projects/{A}/corpora/task")]
    );
    let error = f
        .control
        .storage_grant(
            &alice,
            &StorageScope::project(B, Module::Task).unwrap(),
            "default",
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "forbidden");
    let bad = StorageScope::Project {
        project_id: "../escape".into(),
        module: Module::Task,
    };
    assert_eq!(
        f.control
            .storage_grant(&alice, &bad, "default")
            .await
            .unwrap_err()
            .code,
        "invalid_scope"
    );
}

async fn operations_and_prefix_templates_narrow_the_grant(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    f.grants(&[storage(
        "s",
        "alice",
        &["s3:read", "s3:write"],
        &["*"],
        json!({"operations":["read"],"prefixes":["v1/projects/{project}/corpora/memory/{username}"],"route":"archive"}),
    )])
    .await;
    let grant = f
        .control
        .storage_grant(
            &alice,
            &StorageScope::project(A, Module::Memory).unwrap(),
            "default",
        )
        .await
        .unwrap();
    assert_eq!(grant.route, "archive");
    assert_eq!(
        grant.prefixes(Op::Read),
        [format!("v1/projects/{A}/corpora/memory/alice")]
    );
    for op in [Op::Write, Op::Publish, Op::Delete] {
        assert!(grant.prefixes(op).is_empty());
    }
    assert!(grant.revision > 1);
    grant.check().unwrap();
}

async fn user_memory_is_namespaced_by_the_caller(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let bob = f.alice("bob", &[]).await;
    f.grants(&[rule("s", "authenticated", "", &["s3"], &[])])
        .await;
    let scope = StorageScope::user_memory("laptop-1").unwrap();
    let a = f
        .control
        .storage_grant(&alice, &scope, "default")
        .await
        .unwrap();
    let b = f
        .control
        .storage_grant(&bob, &scope, "default")
        .await
        .unwrap();
    let prefix = &a.prefixes(Op::Write)[0];
    assert!(prefix.starts_with("v1/installations/laptop-1/users/"));
    assert!(prefix.ends_with("/corpora/memory"));
    assert_ne!(prefix, &b.prefixes(Op::Write)[0]);
    assert!(StorageScope::user_memory("a/escape").is_err());
}

async fn the_global_hub_needs_hub_and_one_route(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    f.grants(&[storage("s", "alice", &["s3"], &[], json!({}))])
        .await;
    assert_eq!(
        f.control
            .storage_grant(&alice, &StorageScope::GlobalHub, "default")
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
    f.grants(&[
        storage("s", "alice", &["s3", "hub"], &[], json!({})),
        storage("t", "alice", &["s3:read"], &[], json!({"route":"other"})),
    ])
    .await;
    let error = f
        .control
        .storage_grant(&alice, &StorageScope::GlobalHub, "default")
        .await
        .unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("conflicting_routes", 503)
    );
    f.grants(&[storage("s", "alice", &["s3", "hub"], &[], json!({}))])
        .await;
    let grant = f
        .control
        .storage_grant(&alice, &StorageScope::GlobalHub, "default")
        .await
        .unwrap();
    assert_eq!(
        grant.prefixes(Op::Publish),
        ["v1/hub/global/registry", "v1/hub/global/rules"]
    );
}

async fn hub_discovery_lists_selectors_and_routes(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &["dev"]).await;
    f.grants(&[
        storage("a", "alice", &["hub"], &[A], json!({"route":"archive"})),
        rule("b", "team", "dev", &["hub"], &[B, "*"]),
        rule("c", "anonymous", "", &["hub"], &[B]),
        rule("d", "user", "ali*", &["hub"], &[]),
    ])
    .await;
    let access = f.control.hub_access(Some(&alice)).await.unwrap();
    let selectors: Vec<_> = access
        .selectors()
        .iter()
        .map(|s| (s.id(), s.is_all()))
        .collect();
    assert_eq!(
        selectors,
        [(Some(A), false), (None, true), (Some(B), false)]
    );
    assert_eq!(access.subject(), "local|alice-subject");
    assert_eq!(access.catalog_routes("default"), ["archive", "default"]);
    assert_eq!(access.catalog_route(B, "default").unwrap(), Some("default"));
    assert_eq!(
        access.catalog_route(A, "default").unwrap_err().code,
        "conflicting_routes"
    );
    assert!(access.catalog_route_all("default", "default"));
    assert!(!access.catalog_route_all("archive", "default"));
    access.check().unwrap();
    let anonymous = f.control.hub_access(None).await.unwrap();
    assert_eq!(anonymous.subject(), "anonymous|anonymous");
    assert_eq!(anonymous.selectors().len(), 1);
    assert_eq!(anonymous.selectors()[0].id(), Some(B));
    assert!(access.authorization_revision().parse::<i64>().unwrap() > 1);
}
