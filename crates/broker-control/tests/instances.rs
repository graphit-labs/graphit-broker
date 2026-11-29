//! Installation registration and Now channels.
use broker_control::{InstanceInventory, InstanceProjectVersions, PresenceChannel, PresenceOp};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, B, Fixture, rule},
};

backend_test!(
    registration_replaces_inventories_and_keeps_owners,
    empty_inventories_need_presence_on_every_project,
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

async fn registration_replaces_inventories_and_keeps_owners(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let bob = f.alice("bob", &[]).await;
    f.grants(&[rule("p", "authenticated", "", &["presence:*"], &[])])
        .await;
    let first = inventory("station", &[(A, &["main", "release"]), (B, &["main"])]);
    f.control.register_instance(&alice, &first).await.unwrap();
    f.control.register_instance(&alice, &first).await.unwrap();
    let next = inventory("station", &[(A, &["feature/ação"])]);
    f.control.register_instance(&alice, &next).await.unwrap();
    for (version, registered) in [("feature/ação", true), ("main", false)] {
        let channel = PresenceChannel::new("station", A, version).unwrap();
        let result = f
            .control
            .now_channel(&alice, &channel, PresenceOp::Publish)
            .await;
        assert_eq!(
            result.err().map(|error| error.code),
            (!registered).then_some("not_registered")
        );
    }
    let error = f.control.register_instance(&bob, &first).await.unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("owner_conflict", 409)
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
