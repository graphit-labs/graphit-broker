//! The realtime hub over real proofs: masks, ordering, ownership, signals and slot lifetime.
//! SQLite by default; the PostgreSQL variant runs under the nextest `docker` profile.
use broker_control::{
    InstanceInventory, InstanceProjectVersions, NowChannelAccess, NowProjectAccess,
    PresenceChannel, PresenceOp, Principal,
};
use broker_now_wire::NowSnapshotData;
use broker_presence::{RealtimeHub, RealtimeHubError as HubError, RealtimeHubSignalError};
use broker_test_support::{
    backend::Backend,
    control::{A, B, Fixture, rule},
};
use serde_json::{Value, json};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SCOPES: &[&str] = &["presence-sdk"];

macro_rules! realtime_test {
    ($($case:ident),+ $(,)?) => {$(
        mod $case {
            use broker_test_support::backend::Backend;
            #[tokio::test]
            async fn sqlite() {
                super::$case(Backend::Sqlite).await
            }
            #[tokio::test]
            #[ignore = "docker"]
            async fn postgres() {
                super::$case(Backend::Postgres).await
            }
        }
    )+};
}
realtime_test!(
    replay_masks_orders_and_fences_publications,
    replay_names_the_publishing_person,
    a_slot_lapses_one_ttl_after_its_last_frame,
    token_expiry_ends_the_slot,
    close_ends_slots_and_subscriptions,
);

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
fn channel(id: &str, project: &str, version: &str) -> PresenceChannel {
    PresenceChannel::new(id, project, version).unwrap()
}
fn data(project: &str) -> NowSnapshotData {
    let actor = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
    let available = |items: Value| json!({"availability":"available","total":items.as_array().unwrap().len(),"items":items,"has_more":false,"error":null});
    let wire = json!({"project_id":project,"generated_at":"1000000","sections":{
        "tasks":available(json!([{"id":A,"session_id":B,"title":"Task","owner":actor,"updated_at":"1000000"}])),
        "sessions":available(json!([{"id":B,"title":"Session","owner":actor,"updated_at":"1000000","completed_tasks":1,"total_tasks":2}])),
        "memories":available(json!([{"id":A,"title":" memory ","updated_by":actor,"updated_at":"1000000"}])),
        "knowledge":available(json!([{"slug":"known","title":"Knowledge","updated_at":null}]))
    }});
    let bytes = serde_json::to_vec(&wire).unwrap();
    NowSnapshotData::decode(&bytes, n(bytes.len())).unwrap()
}
fn assert_mask(wire: &Value, bits: u8) {
    for (name, bit) in [
        ("tasks", 1),
        ("sessions", 1),
        ("memories", 2),
        ("knowledge", 4),
    ] {
        let section = &wire["sections"][name];
        if bits & bit != 0 {
            assert_eq!(section["availability"], "available");
        } else {
            assert_eq!(
                *section,
                json!({"availability":"failed","items":[],"total":null,"has_more":null,"error":"forbidden"})
            );
        }
    }
}
/// Presence on A and B plus the module reads in `bits` (1 task, 2 memory, 4 knowledge).
async fn policy(f: &Fixture, bits: u8) {
    let mut caps = vec!["presence:read", "presence:publish"];
    for (bit, cap) in [(1, "task:read"), (2, "memory:read"), (4, "knowledge:read")] {
        if bits & bit != 0 {
            caps.push(cap);
        }
    }
    f.grants(&[rule("live", "authenticated", "", &caps, &[A, B])])
        .await;
}
async fn signed_in(f: &Fixture, sub: &str, extra: Value) -> Principal {
    f.native(&f.jwt(sub, SCOPES, extra), SCOPES).await.unwrap()
}
async fn register(f: &Fixture, principal: &Principal, id: &str, projects: &[&str]) {
    let projects = projects
        .iter()
        .map(|p| {
            InstanceProjectVersions::new((*p).into(), vec!["main".into(), "branch/ação".into()])
                .unwrap()
        })
        .collect();
    let inventory = InstanceInventory::new(id.into(), projects).unwrap();
    f.control
        .register_instance(principal, &inventory)
        .await
        .unwrap();
}
async fn unregister(f: &Fixture, id: &str) {
    for table in ["broker_instance_project_versions", "broker_instances"] {
        f.exec(
            &format!("DELETE FROM {table} WHERE instance_id=$1"),
            &[id.into()],
        )
        .await;
    }
}
async fn project(f: &Fixture, p: &Principal, project: &str) -> NowProjectAccess {
    f.control
        .now_project(p, project, PresenceOp::Read)
        .await
        .unwrap()
}
async fn read(f: &Fixture, p: &Principal, ch: &PresenceChannel) -> NowChannelAccess {
    f.control
        .now_channel(p, ch, PresenceOp::Read)
        .await
        .unwrap()
}
async fn publish(f: &Fixture, p: &Principal, ch: &PresenceChannel) -> NowChannelAccess {
    f.control
        .now_channel(p, ch, PresenceOp::Publish)
        .await
        .unwrap()
}
/// One masked view of `channels` on `project_id` as `reader` sees it.
async fn view(
    f: &Fixture,
    hub: &RealtimeHub,
    reader: &Principal,
    project_id: &str,
    channels: &[&PresenceChannel],
) -> Value {
    let mut proofs = Vec::new();
    for ch in channels {
        proofs.push(read(f, reader, ch).await);
    }
    serde_json::to_value(
        hub.replay(project(f, reader, project_id).await, proofs)
            .unwrap(),
    )
    .unwrap()
}

/// Each instance names the person who publishes it: the display name, else the username,
/// else nothing. Every reader of the project sees it.
async fn replay_names_the_publishing_person(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let carla = json!({"name":" Carla ","preferred_username":"carla"});
    let dan = json!({"name":" ","preferred_username":"dan"});
    let mut publishers = Vec::new();
    for (sub, claims) in [("carla", carla), ("dan", dan), ("erin", json!({}))] {
        let principal = signed_in(&f, sub, claims).await;
        let id = format!("{sub}-laptop");
        register(&f, &principal, &id, &[A]).await;
        publishers.push((principal, channel(&id, A, "main")));
    }
    let hub = RealtimeHub::new(Duration::from_secs(60), n(4)).unwrap();
    let mut handles = Vec::new();
    for (principal, ch) in &publishers {
        let proof = publish(&f, principal, ch).await;
        handles.push(hub.open_publisher(proof, data(A)).unwrap());
    }
    let bruno = signed_in(&f, "bruno", json!({"name":"Bruno"})).await;
    let channels: Vec<_> = publishers.iter().map(|(_, ch)| ch).collect();
    let wire = view(&f, &hub, &bruno, A, &channels).await;
    let people: Vec<_> = wire["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|instance| instance.get("person").cloned())
        .collect();
    assert_eq!(people, vec![Some(json!("Carla")), Some(json!("dan")), None]);
    drop(handles);
    hub.close().await;
}

async fn replay_masks_orders_and_fences_publications(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let alice = signed_in(&f, "alice", json!({})).await;
    for id in ["native", "native-2"] {
        register(&f, &alice, id, &[A, B]).await;
    }
    let native = channel("native", A, "main");
    let second = channel("native-2", A, "main");
    let branch = channel("native", A, "branch/ação");
    let other = channel("native", B, "main");
    let hub = RealtimeHub::new(Duration::from_secs(60), n(1)).unwrap();
    let mut events = hub.subscribe(&project(&f, &alice, A).await).unwrap();
    let mut other_events = hub.subscribe(&project(&f, &alice, B).await).unwrap();
    assert_eq!(
        serde_json::to_value(hub.replay(project(&f, &alice, B).await, vec![]).unwrap()).unwrap(),
        json!({"project_id":B,"instances":[]})
    );
    let handle = hub
        .open_publisher(publish(&f, &alice, &native).await, data(A))
        .unwrap();
    events.recv().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), other_events.recv())
            .await
            .is_err(),
        "a project A signal never reaches B"
    );
    let second_handle = hub
        .open_publisher(publish(&f, &alice, &second).await, data(A))
        .unwrap();
    let branch_handle = hub
        .open_publisher(publish(&f, &alice, &branch).await, data(A))
        .unwrap();
    // Capacity one: two unread signals lag the receiver, which then recovers.
    assert_eq!(
        events.recv().await.unwrap_err(),
        RealtimeHubSignalError::Lagged
    );
    let other_handle = hub
        .open_publisher(publish(&f, &alice, &other).await, data(B))
        .unwrap();
    other_events.recv().await.unwrap();
    let wire = view(&f, &hub, &alice, A, &[&second, &branch, &native]).await;
    let ids: Vec<_> = wire["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["instance_id"].clone(), v["version"].clone()))
        .collect();
    assert_eq!(
        ids,
        vec![
            (json!("native"), json!("branch/ação")),
            (json!("native"), json!("main")),
            (json!("native-2"), json!("main")),
        ]
    );
    assert_eq!(wire.as_object().unwrap().len(), 2);
    for item in wire["instances"].as_array().unwrap() {
        assert_eq!(item.as_object().unwrap().len(), 3);
        assert_mask(&item["now"], 7);
    }
    // Publisher and reader masks intersect; filtered DATA never widens later.
    for bits in 0..8 {
        policy(&f, bits).await;
        handle
            .publish(publish(&f, &alice, &native).await, data(A))
            .unwrap();
        assert_mask(
            &view(&f, &hub, &alice, A, &[&native]).await["instances"][0]["now"],
            bits,
        );
    }
    policy(&f, 1).await;
    handle
        .publish(publish(&f, &alice, &native).await, data(A))
        .unwrap();
    policy(&f, 7).await;
    assert_mask(
        &view(&f, &hub, &alice, A, &[&native]).await["instances"][0]["now"],
        1,
    );
    handle
        .publish(publish(&f, &alice, &native).await, data(A))
        .unwrap();
    // Distinct readers: the project and channel proofs each narrow the view.
    f.grants(&[
        rule(
            "presence",
            "authenticated",
            "",
            &["presence:read", "presence:publish"],
            &[A, B],
        ),
        rule("narrow", "subject", "narrow", &["task:read"], &[A]),
        rule(
            "wide",
            "subject",
            "wide",
            &["task:read", "memory:read", "knowledge:read"],
            &[A],
        ),
    ])
    .await;
    let narrow = signed_in(&f, "narrow", json!({})).await;
    let wide = signed_in(&f, "wide", json!({})).await;
    for (project_reader, channel_reader) in [(&narrow, &wide), (&wide, &narrow)] {
        let replay = hub
            .replay(
                project(&f, project_reader, A).await,
                vec![read(&f, channel_reader, &native).await],
            )
            .unwrap();
        assert_mask(
            &serde_json::to_value(replay).unwrap()["instances"][0]["now"],
            1,
        );
    }
    policy(&f, 7).await;
    // Proofs must be unique and belong to the replayed project.
    for proofs in [
        vec![read(&f, &alice, &other).await],
        vec![
            read(&f, &alice, &native).await,
            read(&f, &alice, &native).await,
        ],
    ] {
        assert_eq!(
            hub.replay(project(&f, &alice, A).await, proofs)
                .unwrap_err(),
            HubError::InvalidContext
        );
    }
    // A new publication supersedes the old one, which can no longer publish.
    let replacement = hub
        .open_publisher(publish(&f, &alice, &native).await, data(A))
        .unwrap();
    assert_eq!(handle.wait_inactive().await, HubError::Superseded);
    assert_eq!(
        handle
            .publish(publish(&f, &alice, &native).await, data(A))
            .unwrap_err(),
        HubError::Superseded
    );
    drop(handle);
    replacement.check_active().unwrap();
    // Dropping a handle withdraws its slot.
    drop(branch_handle);
    assert!(
        view(&f, &hub, &alice, A, &[&branch]).await["instances"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Another owner can neither read nor replace the live publication.
    let mallory = signed_in(&f, "mallory", json!({})).await;
    unregister(&f, "native").await;
    register(&f, &mallory, "native", &[A, B]).await;
    assert_eq!(
        hub.replay(
            project(&f, &alice, A).await,
            vec![read(&f, &alice, &native).await]
        )
        .unwrap_err(),
        HubError::OwnerConflict
    );
    assert_eq!(
        hub.open_publisher(publish(&f, &mallory, &native).await, data(A))
            .unwrap_err(),
        HubError::OwnerConflict
    );
    replacement.check_active().unwrap();
    // A snapshot of another project is refused.
    unregister(&f, "native").await;
    register(&f, &alice, "native", &[A, B]).await;
    assert!(matches!(
        hub.open_publisher(publish(&f, &alice, &native).await, data(B)).unwrap_err(),
        HubError::Authorization(e) if e.code == "snapshot_project_mismatch"
    ));
    drop((replacement, second_handle, other_handle));
    hub.close().await;
}

async fn a_slot_lapses_one_ttl_after_its_last_frame(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let alice = signed_in(&f, "alice", json!({})).await;
    register(&f, &alice, "station", &[A]).await;
    let ch = channel("station", A, "main");
    let (access, proof, renewal) = (
        project(&f, &alice, A).await,
        publish(&f, &alice, &ch).await,
        publish(&f, &alice, &ch).await,
    );
    tokio::time::pause();
    let ttl = Duration::from_secs(10);
    let hub = RealtimeHub::new(ttl, n(8)).unwrap();
    let mut events = hub.subscribe(&access).unwrap();
    let handle = hub.open_publisher(proof, data(A)).unwrap();
    events.recv().await.unwrap();
    // Any inbound frame (a Pong here) and any publication restart the TTL.
    tokio::time::advance(ttl - Duration::from_secs(1)).await;
    handle.seen().unwrap();
    tokio::time::advance(ttl - Duration::from_secs(1)).await;
    handle.publish(renewal, data(A)).unwrap();
    events.recv().await.unwrap();
    tokio::time::advance(ttl - Duration::from_secs(1)).await;
    handle.check_active().unwrap();
    // Silence for one TTL: maintenance ends the slot and signals the project.
    tokio::time::advance(Duration::from_secs(2)).await;
    events.recv().await.unwrap();
    assert_eq!(handle.wait_inactive().await, HubError::Closed);
    assert_eq!(handle.check_active().unwrap_err(), HubError::Closed);
    tokio::time::resume();
    assert!(
        view(&f, &hub, &alice, A, &[&ch]).await["instances"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // The channel is free for a new publication.
    let reopened = hub
        .open_publisher(publish(&f, &alice, &ch).await, data(A))
        .unwrap();
    drop(handle);
    reopened.check_active().unwrap();
    hub.close().await;
}

async fn token_expiry_ends_the_slot(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let alice = signed_in(&f, "alice", json!({"exp": now + 30})).await;
    register(&f, &alice, "station", &[A]).await;
    let ch = channel("station", A, "main");
    let (access, proof) = (project(&f, &alice, A).await, publish(&f, &alice, &ch).await);
    tokio::time::pause();
    // The TTL is longer than the token; the token's expiry governs.
    let hub = RealtimeHub::new(Duration::from_secs(600), n(8)).unwrap();
    let mut events = hub.subscribe(&access).unwrap();
    let handle = hub.open_publisher(proof, data(A)).unwrap();
    events.recv().await.unwrap();
    tokio::time::advance(Duration::from_secs(31)).await;
    events.recv().await.unwrap();
    assert_eq!(
        handle.wait_inactive().await,
        HubError::AuthenticationExpired
    );
    assert_eq!(
        handle.check_active().unwrap_err(),
        HubError::AuthenticationExpired
    );
    // Expired proofs are refused outright.
    assert!(matches!(
        hub.subscribe(&access).unwrap_err(),
        HubError::Authorization(e) if e.code == "unauthenticated"
    ));
    hub.close().await;
}

async fn close_ends_slots_and_subscriptions(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let alice = signed_in(&f, "alice", json!({})).await;
    register(&f, &alice, "station", &[A]).await;
    let ch = channel("station", A, "main");
    let hub = RealtimeHub::new(Duration::from_secs(60), n(8)).unwrap();
    let mut events = hub.subscribe(&project(&f, &alice, A).await).unwrap();
    let handle = hub
        .open_publisher(publish(&f, &alice, &ch).await, data(A))
        .unwrap();
    hub.close().await;
    assert!(hub.is_closed());
    assert_eq!(handle.wait_inactive().await, HubError::Closed);
    loop {
        match events.recv().await {
            Err(RealtimeHubSignalError::Closed) => break,
            Ok(()) | Err(RealtimeHubSignalError::Lagged) => {}
        }
    }
    assert_eq!(
        hub.open_publisher(publish(&f, &alice, &ch).await, data(A))
            .unwrap_err(),
        HubError::Closed
    );
    assert_eq!(
        hub.subscribe(&project(&f, &alice, A).await).unwrap_err(),
        HubError::Closed
    );
    drop((handle, events));
    let weak = Arc::downgrade(&hub);
    drop(hub);
    assert!(weak.upgrade().is_none());
}
