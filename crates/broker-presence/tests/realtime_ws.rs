//! `WS /v1/realtime` over real TCP: views, heartbeats, keepalive, expiry, limits and shutdown.
//! SQLite by default; the PostgreSQL variant runs under the nextest `docker` profile.
use axum::http::{StatusCode, header};
use broker_control::{InstanceInventory, InstanceProjectVersions, Principal};
use broker_now_wire::NowSnapshotData;
use broker_presence::{RealtimeHttpConfig, RealtimeHub, realtime_router};
use broker_test_support::{
    backend::Backend,
    control::{A, B, Fixture, LOCAL_AUDIENCE, rule},
    server::Server,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Error as WsError, Message, client::IntoClientRequest},
};

const SCOPES: &[&str] = &["presence-sdk"];
const LOCAL_RAW: &str = "gb_at_carol";

macro_rules! realtime_test {
    ($($case:ident),+ $(,)?) => {$(
        mod $case {
            use broker_test_support::backend::Backend;
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn sqlite() {
                super::$case(Backend::Sqlite).await
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            #[ignore = "docker"]
            async fn postgres() {
                super::$case(Backend::Postgres).await
            }
        }
    )+};
}
realtime_test!(
    publishers_and_subscribers_share_masked_views,
    heartbeat_reauthorizes_without_replay,
    missing_pong_drops_the_slot_after_the_ttl,
    token_expiry_closes_the_slot,
    frames_are_bounded_whole,
    shutdown_closes_sockets_and_refuses_upgrades,
);

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
fn data(project: &str) -> NowSnapshotData {
    let actor = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
    let available = |items: Value| json!({"availability":"available","total":items.as_array().unwrap().len(),"items":items,"has_more":false,"error":null});
    let wire = json!({"project_id":project,"generated_at":"1000000","sections":{
        "tasks":available(json!([{"id":A,"session_id":B,"title":"Task","owner":actor,"lease_expires_at":"2000000","updated_at":"1000000"}])),
        "sessions":available(json!([{"id":B,"title":"Session","owner":actor,"lease_expires_at":"2000000","updated_at":"1000000","completed_tasks":1,"total_tasks":2}])),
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
            assert_eq!(section["error"], "forbidden", "{name}");
        }
    }
}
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
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
async fn register(f: &Fixture, principal: &Principal, id: &str, projects: &[&str]) {
    let projects = projects
        .iter()
        .map(|p| {
            InstanceProjectVersions::new((*p).into(), vec!["main".into(), "branch/ação".into()])
                .unwrap()
        })
        .collect();
    f.control
        .register_instance(
            principal,
            &InstanceInventory::new(id.into(), projects).unwrap(),
        )
        .await
        .unwrap();
}
/// A Broker JWT for `sub` whose installations `ids` serve A and B.
async fn native(f: &Fixture, sub: &str, ids: &[&str]) -> String {
    let raw = f.jwt(sub, SCOPES, json!({}));
    let principal = f.native(&raw, SCOPES).await.unwrap();
    for id in ids {
        register(f, &principal, id, &[A, B]).await;
    }
    raw
}
fn cfg(timeout: Duration, bytes: usize) -> RealtimeHttpConfig {
    RealtimeHttpConfig {
        required_scopes: SCOPES.iter().map(|s| (*s).into()).collect(),
        command_bytes: n(bytes),
        outbound_bytes: n(bytes),
        operation_timeout: timeout,
    }
}
async fn serve(f: &Fixture, hub: &Arc<RealtimeHub>, local: bool, bytes: usize) -> Server {
    let audience = local.then(|| LOCAL_AUDIENCE.to_owned());
    let router = realtime_router(
        f.control.clone(),
        audience,
        cfg(Duration::from_secs(8), bytes),
        hub.clone(),
    )
    .unwrap();
    Server::start(router).await
}
async fn connection(server: &Server, raw: Option<&str>) -> Result<Socket, WsError> {
    let mut request = format!("ws://{}/v1/realtime", server.address)
        .into_client_request()
        .unwrap();
    if let Some(raw) = raw {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {raw}").parse().unwrap(),
        );
    }
    let (socket, response) = tokio::time::timeout(Duration::from_secs(10), connect_async(request))
        .await
        .unwrap()?;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    Ok(socket)
}
async fn refused(server: &Server, raw: Option<&str>) -> StatusCode {
    match connection(server, raw).await {
        Err(WsError::Http(response)) => response.status(),
        _ => panic!("expected a refusal before 101"),
    }
}
async fn send(socket: &mut Socket, value: Value) {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}
/// The next JSON frame; reading also answers the server's pings.
async fn receive(socket: &mut Socket) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await
            .unwrap()
        {
            Some(Ok(Message::Text(text))) => return serde_json::from_str(&text).unwrap(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("unexpected frame {other:?}"),
        }
    }
}
/// No JSON frame arrives for `period`, while pings keep being answered.
async fn quiet(socket: &mut Socket, period: Duration) {
    let end = tokio::time::Instant::now() + period;
    loop {
        match tokio::time::timeout_at(end, socket.next()).await {
            Err(_) => return,
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(other) => panic!("expected silence, got {other:?}"),
        }
    }
}
async fn closed(socket: &mut Socket, code: &str, close: u16) {
    loop {
        let value = receive(socket).await;
        if value["type"] == "snapshot" {
            continue;
        }
        assert_eq!(value, json!({"type":"error","code":code}));
        break;
    }
    loop {
        match tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await
            .unwrap()
        {
            Some(Ok(Message::Close(Some(frame)))) => {
                assert_eq!(u16::from(frame.code), close);
                return;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("expected close, got {other:?}"),
        }
    }
}
async fn publish(socket: &mut Socket, id: &str, project: &str, version: &str, marker: &str) {
    let mut snapshot = serde_json::to_value(data(project)).unwrap();
    snapshot["generated_at"] = json!(marker);
    send(socket, json!({"op":"publish","instance_id":id,"project_id":project,"version":version,"snapshot":snapshot})).await;
}
async fn publisher(server: &Server, raw: &str, id: &str, project: &str, version: &str) -> Socket {
    let mut socket = connection(server, Some(raw)).await.unwrap();
    publish(&mut socket, id, project, version, "1000000").await;
    let welcome = receive(&mut socket).await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert_eq!(welcome.as_object().unwrap().len(), 2);
    socket
}
async fn subscriber(server: &Server, raw: &str, command: Value) -> (Socket, Value) {
    let mut socket = connection(server, Some(raw)).await.unwrap();
    send(&mut socket, command).await;
    let welcome = receive(&mut socket).await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert!(
        welcome["heartbeat_timeout_ns"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            > 0
    );
    let snapshot = receive(&mut socket).await;
    assert_eq!(snapshot["type"], "snapshot");
    (socket, snapshot)
}
fn ids(frame: &Value) -> Vec<(String, String)> {
    assert_eq!(frame["type"], "snapshot");
    assert_eq!(frame.as_object().unwrap().len(), 3);
    frame["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            assert_eq!(v.as_object().unwrap().len(), 3);
            assert_eq!(v["now"]["project_id"], frame["project_id"]);
            (
                v["instance_id"].as_str().unwrap().into(),
                v["version"].as_str().unwrap().into(),
            )
        })
        .collect()
}
fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(a, b)| ((*a).into(), (*b).into()))
        .collect()
}
async fn disconnected(socket: &mut Socket) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::time::timeout_at(end, socket.next()).await.unwrap() {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
            _ => {}
        }
    }
}
/// A local human `carol` with a bearer for [`LOCAL_AUDIENCE`] whose installation `local`
/// serves A.
async fn carol(f: &Fixture) {
    f.user("carol", "human", &[]).await;
    f.bearer(
        LOCAL_RAW,
        "carol",
        LOCAL_AUDIENCE,
        SCOPES,
        Duration::from_secs(600),
    )
    .await;
    let principal = f.local(LOCAL_RAW, SCOPES).await.unwrap();
    register(f, &principal, "local", &[A]).await;
}

async fn publishers_and_subscribers_share_masked_views(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["native", "native-2"]).await;
    carol(&f).await;
    let hub = RealtimeHub::new(Duration::from_secs(60), n(32)).unwrap();
    let native_server = serve(&f, &hub, false, 65536).await;
    let local_server = serve(&f, &hub, true, 65536).await;
    for (server, token) in [
        (&native_server, None),
        (&native_server, Some(LOCAL_RAW)),
        (&local_server, Some(raw.as_str())),
    ] {
        assert_eq!(refused(server, token).await, StatusCode::UNAUTHORIZED);
    }
    let unscoped = f.jwt("alice", &[], json!({}));
    assert_eq!(
        refused(&native_server, Some(&unscoped)).await,
        StatusCode::FORBIDDEN
    );
    let mut p1 = publisher(&native_server, &raw, "native", A, "main").await;
    let _p2 = publisher(&native_server, &raw, "native-2", A, "main").await;
    let _branch = publisher(&native_server, &raw, "native", A, "branch/ação").await;
    let _other = publisher(&native_server, &raw, "native", B, "main").await;
    let _local = publisher(&local_server, LOCAL_RAW, "local", A, "main").await;
    let expected = pairs(&[
        ("local", "main"),
        ("native", "branch/ação"),
        ("native", "main"),
        ("native-2", "main"),
    ]);
    let (mut sub, frame) = subscriber(
        &native_server,
        &raw,
        json!({"op":"subscribe","project_id":A}),
    )
    .await;
    assert_eq!(ids(&frame), expected);
    for item in frame["instances"].as_array().unwrap() {
        assert_mask(&item["now"], 7);
    }
    for (filter, count) in [
        (json!({"instance_id":"native"}), 2),
        (json!({"version":"branch/ação"}), 1),
        (json!({"instance_id":"native","version":"main"}), 1),
        (json!({"instance_id":"absent"}), 0),
    ] {
        let mut command = json!({"op":"subscribe","project_id":A});
        for (k, v) in filter.as_object().unwrap() {
            command[k] = v.clone();
        }
        let (socket, view) = subscriber(&native_server, &raw, command).await;
        assert_eq!(ids(&view).len(), count);
        drop(socket);
    }
    let (mut bsub, bview) = subscriber(
        &native_server,
        &raw,
        json!({"op":"subscribe","project_id":B}),
    )
    .await;
    assert_eq!(ids(&bview), pairs(&[("native", "main")]));
    // A publication signals its own project only; the replay carries current masks.
    for (bits, marker) in [(1, "1000001"), (6, "1000002"), (7, "1000003")] {
        policy(&f, bits).await;
        publish(&mut p1, "native", A, "main", marker).await;
        let view = receive(&mut sub).await;
        assert_eq!(ids(&view), expected);
        assert_eq!(view["instances"][2]["now"]["generated_at"], marker);
        for item in view["instances"].as_array().unwrap() {
            assert_mask(&item["now"], bits);
        }
    }
    quiet(&mut bsub, Duration::from_millis(100)).await;
    // A new publication supersedes; a publisher cannot switch channels.
    let mut replacement = publisher(&native_server, &raw, "native", A, "main").await;
    closed(&mut p1, "superseded", 1008).await;
    publish(&mut replacement, "native", B, "main", "1000004").await;
    closed(&mut replacement, "invalid_data", 1008).await;
    drop((sub, bsub));
    // A malformed or role-less first command never receives a welcome.
    for command in [
        json!({"op":"heartbeat"}),
        json!({"op":"subscribe","project_id":A,"version":null}),
        json!({"op":"subscribe","project_id":A,"instance_id":""}),
        json!(["heartbeat"]),
    ] {
        let mut invalid = connection(&native_server, Some(&raw)).await.unwrap();
        send(&mut invalid, command).await;
        closed(&mut invalid, "invalid_data", 1008).await;
    }
    // Only the registered owner publishes, and only registered versions.
    let foreign = f.jwt("mallory", SCOPES, json!({}));
    let mut invalid = connection(&native_server, Some(&foreign)).await.unwrap();
    publish(&mut invalid, "native-2", A, "main", "1000000").await;
    closed(&mut invalid, "owner_conflict", 1008).await;
    let mut invalid = connection(&native_server, Some(&raw)).await.unwrap();
    publish(&mut invalid, "native-2", A, "not-registered", "1000000").await;
    closed(&mut invalid, "not_registered", 1008).await;
    hub.close().await;
    native_server.stop().await;
    local_server.stop().await;
}

async fn heartbeat_reauthorizes_without_replay(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["native"]).await;
    carol(&f).await;
    let hub = RealtimeHub::new(Duration::from_secs(60), n(32)).unwrap();
    let server = serve(&f, &hub, false, 65536).await;
    let local_server = serve(&f, &hub, true, 65536).await;
    let mut writer = publisher(&server, &raw, "native", A, "main").await;
    let (mut reader, view) =
        subscriber(&server, &raw, json!({"op":"subscribe","project_id":A})).await;
    assert_eq!(ids(&view).len(), 1);
    // Heartbeats never produce a replay frame.
    for _ in 0..3 {
        send(&mut reader, json!({"op":"heartbeat"})).await;
    }
    quiet(&mut reader, Duration::from_millis(300)).await;
    // Only a hub signal replays.
    publish(&mut writer, "native", A, "main", "1000001").await;
    let view = receive(&mut reader).await;
    assert_eq!(view["instances"][0]["now"]["generated_at"], "1000001");
    send(&mut reader, json!({"op":"heartbeat"})).await;
    quiet(&mut reader, Duration::from_millis(100)).await;
    // A revoked grant closes the socket on the next heartbeat.
    f.grants(&[rule(
        "publish-only",
        "authenticated",
        "",
        &["presence:publish"],
        &[A],
    )])
    .await;
    send(&mut reader, json!({"op":"heartbeat"})).await;
    closed(&mut reader, "forbidden", 1008).await;
    // A revoked local bearer is unauthenticated on the next heartbeat.
    policy(&f, 7).await;
    let (mut local, _) = subscriber(
        &local_server,
        LOCAL_RAW,
        json!({"op":"subscribe","project_id":A}),
    )
    .await;
    f.exec(
        "DELETE FROM local_tokens WHERE token_id=$1",
        &[LOCAL_RAW.into()],
    )
    .await;
    send(&mut local, json!({"op":"heartbeat"})).await;
    closed(&mut local, "unauthenticated", 1008).await;
    hub.close().await;
    server.stop().await;
    local_server.stop().await;
}

async fn missing_pong_drops_the_slot_after_the_ttl(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["silent", "answering"]).await;
    let ttl = Duration::from_millis(900);
    let hub = RealtimeHub::new(ttl, n(32)).unwrap();
    let server = serve(&f, &hub, false, 65536).await;
    // The silent publisher never reads again, so it never answers a ping.
    let mut silent = publisher(&server, &raw, "silent", A, "main").await;
    // The answering publisher keeps reading, and the client answers each ping.
    let mut answering = publisher(&server, &raw, "answering", A, "main").await;
    let answered = tokio::spawn(async move {
        while let Some(Ok(frame)) = answering.next().await {
            assert!(
                matches!(frame, Message::Ping(_)),
                "unexpected frame {frame:?}"
            );
        }
    });
    let (mut reader, view) =
        subscriber(&server, &raw, json!({"op":"subscribe","project_id":A})).await;
    assert_eq!(
        ids(&view),
        pairs(&[("answering", "main"), ("silent", "main")])
    );
    let started = Instant::now();
    let view = receive(&mut reader).await;
    assert_eq!(ids(&view), pairs(&[("answering", "main")]));
    assert!(
        started.elapsed() < ttl * 2,
        "the slot lapses within one TTL"
    );
    // Pongs keep the answering publisher (and this subscriber) live well past the TTL.
    quiet(&mut reader, ttl * 3).await;
    assert!(!answered.is_finished());
    closed(&mut silent, "closed", 1000).await;
    answered.abort();
    hub.close().await;
    server.stop().await;
}

async fn token_expiry_closes_the_slot(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["native"]).await;
    let expiring = f.jwt("alice", SCOPES, json!({"exp": seconds() + 2}));
    let hub = RealtimeHub::new(Duration::from_secs(60), n(32)).unwrap();
    let server = serve(&f, &hub, false, 65536).await;
    let mut writer = publisher(&server, &expiring, "native", A, "main").await;
    let (mut reader, view) =
        subscriber(&server, &raw, json!({"op":"subscribe","project_id":A})).await;
    assert_eq!(ids(&view).len(), 1);
    let (mut expiring_reader, _) =
        subscriber(&server, &expiring, json!({"op":"subscribe","project_id":B})).await;
    closed(&mut writer, "unauthenticated", 1008).await;
    assert!(ids(&receive(&mut reader).await).is_empty());
    closed(&mut expiring_reader, "unauthenticated", 1008).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        refused(&server, Some(&expiring)).await,
        StatusCode::UNAUTHORIZED
    );
    hub.close().await;
    server.stop().await;
}

async fn frames_are_bounded_whole(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["native"]).await;
    let hub = RealtimeHub::new(Duration::from_secs(60), n(32)).unwrap();
    let large = serve(&f, &hub, false, 65536).await;
    let small = serve(&f, &hub, false, 128).await;
    let _writer = publisher(&large, &raw, "native", A, "main").await;
    let mut oversize = connection(&small, Some(&raw)).await.unwrap();
    oversize
        .send(Message::Text("x".repeat(1024).into()))
        .await
        .unwrap();
    closed(&mut oversize, "too_large", 1009).await;
    // The view does not fit: the welcome arrives, the snapshot is never truncated.
    let mut output = connection(&small, Some(&raw)).await.unwrap();
    send(&mut output, json!({"op":"subscribe","project_id":A})).await;
    assert_eq!(receive(&mut output).await["type"], "welcome");
    closed(&mut output, "too_large", 1009).await;
    hub.close().await;
    large.stop().await;
    small.stop().await;
}

async fn shutdown_closes_sockets_and_refuses_upgrades(backend: Backend) {
    let f = Fixture::new(backend).await;
    policy(&f, 7).await;
    let raw = native(&f, "alice", &["native"]).await;
    let hub = RealtimeHub::new(Duration::from_secs(60), n(32)).unwrap();
    let server = serve(&f, &hub, false, 65536).await;
    let mut writer = publisher(&server, &raw, "native", A, "main").await;
    let (mut reader, _) = subscriber(&server, &raw, json!({"op":"subscribe","project_id":A})).await;
    let mut idle = connection(&server, Some(&raw)).await.unwrap();
    // Close returns once every connection has finished; read the notices afterwards.
    let closing = tokio::spawn({
        let hub = hub.clone();
        async move { hub.close().await }
    });
    closed(&mut writer, "closed", 1000).await;
    closed(&mut reader, "closed", 1000).await;
    closed(&mut idle, "closed", 1000).await;
    for socket in [&mut writer, &mut reader, &mut idle] {
        disconnected(socket).await;
    }
    tokio::time::timeout(Duration::from_secs(10), closing)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refused(&server, Some(&raw)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    server.stop().await;
}
