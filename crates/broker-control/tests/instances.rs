//! Installation registration, own-inventory reads, the listing and Now channels.
use broker_control::{
    InstanceInventory, InstanceListQuery, InstanceProjectVersions, PresenceChannel, PresenceOp,
    RegistrationChange,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, B, Fixture, rule},
};
use std::num::NonZeroUsize;

backend_test!(
    registration_creates_updates_and_keeps_owners,
    empty_inventories_need_presence_on_every_project,
    own_reads_need_presence_read_on_every_project,
    listing_pages_and_projects_visible_versions,
    now_channels_need_registration_and_ownership_to_publish,
);

fn inventory(id: &str, projects: &[(&str, &[&str])]) -> InstanceInventory {
    InstanceInventory::new(
        id.into(),
        projects
            .iter()
            .map(|(p, v)| {
                InstanceProjectVersions::new((*p).into(), v.iter().map(|s| (*s).into()).collect())
                    .unwrap()
            })
            .collect(),
    )
    .unwrap()
}
fn query(
    limit: usize,
    after: Option<&str>,
    instance: Option<&str>,
    version: Option<&str>,
) -> InstanceListQuery {
    InstanceListQuery::new(
        NonZeroUsize::new(limit).unwrap(),
        after.map(Into::into),
        instance.map(Into::into),
        None,
        version.map(Into::into),
    )
    .unwrap()
}

async fn registration_creates_updates_and_keeps_owners(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let bob = f.alice("bob", &[]).await;
    f.grants(&[rule("p", "authenticated", "", &["presence:*"], &[])])
        .await;
    let first = inventory("station", &[(A, &["main", "release"]), (B, &["main"])]);
    let created = f.control.register_instance(&alice, &first).await.unwrap();
    assert_eq!(created.change, RegistrationChange::Created);
    assert_eq!(created.created_at, created.updated_at);
    let same = f.control.register_instance(&alice, &first).await.unwrap();
    assert_eq!(same.change, RegistrationChange::Unchanged);
    assert_eq!(same.updated_at, created.updated_at);
    let next = inventory("station", &[(A, &["feature/ação"])]);
    let updated = f.control.register_instance(&alice, &next).await.unwrap();
    assert_eq!(updated.change, RegistrationChange::Updated);
    assert_eq!(updated.created_at, created.created_at);
    assert!(updated.updated_at >= created.updated_at);
    let stored = f
        .control
        .instance_inventory(&alice, "station")
        .await
        .unwrap();
    assert_eq!(stored.inventory, next);
    let error = f.control.register_instance(&bob, &first).await.unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("owner_conflict", 409)
    );
    assert_eq!(
        f.control
            .instance_inventory(&bob, "station")
            .await
            .unwrap_err()
            .code,
        "owner_conflict"
    );
    f.grants(&[rule("p", "authenticated", "", &["presence:publish"], &[A])])
        .await;
    assert_eq!(
        f.control
            .register_instance(&alice, &first)
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
}

async fn empty_inventories_need_presence_on_every_project(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let empty = inventory("idle", &[]);
    f.grants(&[rule("p", "user", "alice", &["presence:publish"], &[A])])
        .await;
    assert_eq!(
        f.control
            .register_instance(&alice, &empty)
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
    f.grants(&[rule("p", "user", "alice", &["presence:*"], &["*"])])
        .await;
    f.control.register_instance(&alice, &empty).await.unwrap();
    let stored = f.control.instance_inventory(&alice, "idle").await.unwrap();
    assert!(stored.inventory.projects().is_empty());
}

async fn own_reads_need_presence_read_on_every_project(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    f.grants(&[rule("p", "user", "alice", &["presence:*"], &[])])
        .await;
    f.control
        .register_instance(
            &alice,
            &inventory("station", &[(A, &["main"]), (B, &["main"])]),
        )
        .await
        .unwrap();
    for (id, code) in [("missing", "not_found"), ("_bad", "invalid_inventory")] {
        assert_eq!(
            f.control
                .instance_inventory(&alice, id)
                .await
                .unwrap_err()
                .code,
            code
        );
    }
    f.grants(&[rule("p", "user", "alice", &["presence:read"], &[A])])
        .await;
    assert_eq!(
        f.control
            .instance_inventory(&alice, "station")
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
}

async fn listing_pages_and_projects_visible_versions(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let bob = f.alice("bob", &[]).await;
    f.grants(&[rule("p", "authenticated", "", &["presence:*"], &[])])
        .await;
    for id in ["a1", "a2", "a3"] {
        let projects: &[(&str, &[&str])] = &[(A, &["main", "next"]), (B, &["main"])];
        f.control
            .register_instance(&alice, &inventory(id, projects))
            .await
            .unwrap();
    }
    f.control
        .register_instance(&bob, &inventory("b1", &[(B, &["main"])]))
        .await
        .unwrap();
    f.control
        .register_instance(&bob, &inventory("b2", &[]))
        .await
        .unwrap();
    let first = f
        .control
        .list_instances(&alice, &query(2, None, None, None))
        .await
        .unwrap();
    let ids: Vec<_> = first
        .items
        .iter()
        .map(|i| i.inventory.instance_id())
        .collect();
    assert_eq!(ids, ["a1", "a2"]);
    assert_eq!(first.next_after.as_deref(), Some("a2"));
    let rest = f
        .control
        .list_instances(&alice, &query(10, Some("a2"), None, None))
        .await
        .unwrap();
    let ids: Vec<_> = rest
        .items
        .iter()
        .map(|i| i.inventory.instance_id())
        .collect();
    // Bob's empty inventory is visible only to Bob.
    assert_eq!(ids, ["a3", "b1"]);
    assert!(rest.next_after.is_none());
    f.grants(&[rule("p", "authenticated", "", &["presence:read"], &[A])])
        .await;
    let list = f
        .control
        .list_instances(&alice, &query(10, None, None, Some("next")))
        .await
        .unwrap();
    assert_eq!(list.items.len(), 3);
    for item in &list.items {
        assert_eq!(item.inventory.projects().len(), 1);
        assert_eq!(item.inventory.projects()[0].project_id(), A);
        assert_eq!(item.inventory.projects()[0].versions(), ["next"]);
    }
    let list = f
        .control
        .list_instances(&bob, &query(10, None, Some("a2"), None))
        .await
        .unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].inventory.instance_id(), "a2");
}

async fn now_channels_need_registration_and_ownership_to_publish(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let bob = f.alice("bob", &[]).await;
    f.grants(&[
        rule("p", "authenticated", "", &["presence:*"], &[]),
        rule("t", "user", "bob", &["task:read"], &[A]),
    ])
    .await;
    f.control
        .register_instance(&alice, &inventory("station", &[(A, &["main"])]))
        .await
        .unwrap();
    let channel = PresenceChannel::new("station", A, "main").unwrap();
    let publish = f
        .control
        .now_channel(&alice, &channel, PresenceOp::Publish)
        .await
        .unwrap();
    assert_eq!(publish.registered_owner().subject(), "alice-subject");
    publish.check().unwrap();
    let read = f
        .control
        .now_channel(&bob, &channel, PresenceOp::Read)
        .await
        .unwrap();
    let mask = read.read_mask();
    assert!(mask.task && !mask.memory && !mask.knowledge);
    assert_eq!(
        f.control
            .now_channel(&bob, &channel, PresenceOp::Publish)
            .await
            .unwrap_err()
            .code,
        "owner_conflict"
    );
    let other = PresenceChannel::new("station", A, "other").unwrap();
    assert_eq!(
        f.control
            .now_channel(&alice, &other, PresenceOp::Publish)
            .await
            .unwrap_err()
            .code,
        "not_registered"
    );
    let project = f
        .control
        .now_project(&bob, B, PresenceOp::Read)
        .await
        .unwrap();
    assert_eq!(project.project_id(), B);
    assert!(!project.read_mask().task);
    f.grants(&[]).await;
    assert_eq!(
        f.control
            .now_project(&bob, A, PresenceOp::Read)
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
}
