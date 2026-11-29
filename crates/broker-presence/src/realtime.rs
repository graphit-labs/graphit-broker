//! `WS /v1/realtime`: Now publishers and subscribers over one [`RealtimeHub`].
//!
//! A connection lives until its token expires or one hub TTL passes without an inbound
//! frame. The server pings every third of the TTL, so a peer that answers stays live; a
//! subscriber `heartbeat` re-authorizes the project without a replay.
use super::{
    RealtimeHub, RealtimeHubError, RealtimeHubSignalError, RealtimeProjectSubscription,
    RealtimePublisherHandle,
};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use broker_control::{
    Accept, Control, Error, ErrorKind, InstanceInventory, InstanceProjectVersions, PresenceChannel,
    PresenceOp, Principal,
};
use broker_now_wire::{MapOnly, NowSnapshotData};
use futures_util::StreamExt;
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    io::{self, Write},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, MissedTickBehavior, timeout_at};
use tokio_tungstenite::tungstenite::Error as SocketError;
use zeroize::Zeroizing;

/// Every cap, scope and operation budget is supplied by the serving application.
pub struct RealtimeHttpConfig {
    pub required_scopes: Vec<String>,
    pub command_bytes: NonZeroUsize,
    pub outbound_bytes: NonZeroUsize,
    pub operation_timeout: Duration,
}
broker_security::redacted!(RealtimeHttpConfig);

struct RouteState {
    control: Arc<Control>,
    accept: Accept,
    config: RealtimeHttpConfig,
    hub: Arc<RealtimeHub>,
}
impl RouteState {
    async fn principal(&self, raw: &str) -> Result<Principal, Error> {
        self.control.authenticate(raw, &self.accept).await
    }
}
/// `WS /v1/realtime` over `hub`. Callers present Broker JWTs, or local bearers of
/// `local_audience`.
pub fn realtime_router(
    control: Arc<Control>,
    local_audience: Option<String>,
    config: RealtimeHttpConfig,
    hub: Arc<RealtimeHub>,
) -> Result<Router, Error> {
    if !crate::http::valid_timeout(config.operation_timeout)
        || config.required_scopes.iter().any(|s| s.trim().is_empty())
        || config.command_bytes.get() > isize::MAX as usize
        || config.outbound_bytes.get() > isize::MAX as usize
        || local_audience
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
    {
        return Err(Error::configuration());
    }
    let state = Arc::new(RouteState {
        control,
        accept: Accept {
            native: local_audience.is_none(),
            local: local_audience,
            upstream: false,
            scopes: config.required_scopes.clone(),
        },
        config,
        hub,
    });
    Ok(Router::new()
        .route("/v1/realtime", get(upgrade))
        .with_state(state))
}
async fn upgrade(
    State(route): State<Arc<RouteState>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Result<Response, Error> {
    if route.hub.is_closed() {
        return Err(Failure::CLOSED.http());
    }
    let credential = crate::http::optional_bearer(&headers)
        .ok()
        .flatten()
        .ok_or_else(Error::unauthorized)?;
    let raw = Zeroizing::new(credential.token().to_owned());
    let principal = tokio::time::timeout(route.config.operation_timeout, route.principal(&raw))
        .await
        .map_err(|_| Failure::DEADLINE.http())??;
    let auth_expiry = principal.authentication_expiry();
    if Instant::now() >= auth_expiry {
        return Err(Failure::UNAUTHENTICATED.http());
    }
    let cap = route.config.command_bytes.get();
    Ok(upgrade
        .max_frame_size(cap)
        .max_message_size(cap)
        .on_upgrade(move |socket| async move {
            let hub = route.hub.clone();
            if hub.is_closed() {
                return;
            }
            let connection = Connection {
                socket,
                route,
                raw,
                auth_expiry,
                last_seen: Instant::now(),
                write_incomplete: false,
            };
            hub.tasks.track_future(connection.run()).await;
        }))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Failure {
    code: &'static str,
    close: u16,
}
impl Failure {
    const INVALID: Self = Self {
        code: "invalid_data",
        close: 1008,
    };
    const TOO_LARGE: Self = Self {
        code: "too_large",
        close: 1009,
    };
    const UNAUTHENTICATED: Self = Self {
        code: "unauthenticated",
        close: 1008,
    };
    const FORBIDDEN: Self = Self {
        code: "forbidden",
        close: 1008,
    };
    const DEADLINE: Self = Self {
        code: "deadline",
        close: 1011,
    };
    const UNAVAILABLE: Self = Self {
        code: "authorization_unavailable",
        close: 1011,
    };
    const CLOSED: Self = Self {
        code: "closed",
        close: 1000,
    };
    const SUPERSEDED: Self = Self {
        code: "superseded",
        close: 1008,
    };
    const BACKPRESSURE: Self = Self {
        code: "backpressure",
        close: 1013,
    };
    const OWNER_CONFLICT: Self = Self {
        code: "owner_conflict",
        close: 1008,
    };
    fn http(self) -> Error {
        let (kind, status) = match self.code {
            "unauthenticated" => (ErrorKind::Unauthenticated, StatusCode::UNAUTHORIZED),
            "forbidden" => (ErrorKind::Forbidden, StatusCode::FORBIDDEN),
            "invalid_data" => (ErrorKind::Invalid, StatusCode::BAD_REQUEST),
            "deadline" => (ErrorKind::Unavailable, StatusCode::GATEWAY_TIMEOUT),
            _ => (ErrorKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
        };
        Error::new(kind, self.code, self.code).with_status(status)
    }
    fn socket(e: axum::Error) -> Self {
        match e.into_inner().downcast::<SocketError>() {
            Ok(e) => match *e {
                SocketError::Capacity(_) => Self::TOO_LARGE,
                SocketError::ConnectionClosed | SocketError::AlreadyClosed | SocketError::Io(_) => {
                    Self::CLOSED
                }
                _ => Self::INVALID,
            },
            Err(_) => Self::UNAVAILABLE,
        }
    }
}
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        match e.code {
            "unauthenticated" => Self::UNAUTHENTICATED,
            "forbidden" | "insufficient_scope" => Self::FORBIDDEN,
            "deadline" => Self::DEADLINE,
            "closed" => Self::CLOSED,
            "outcome_uncertain" => Self {
                code: "outcome_uncertain",
                close: 1011,
            },
            "not_registered" => Self {
                code: "not_registered",
                close: 1008,
            },
            "owner_conflict" => Self::OWNER_CONFLICT,
            _ if e.kind == ErrorKind::Invalid => Self::INVALID,
            _ => Self::UNAVAILABLE,
        }
    }
}
impl From<RealtimeHubError> for Failure {
    fn from(e: RealtimeHubError) -> Self {
        match e {
            RealtimeHubError::Authorization(e) => e.into(),
            RealtimeHubError::InvalidContext => Self::INVALID,
            RealtimeHubError::OwnerConflict => Self::OWNER_CONFLICT,
            RealtimeHubError::AuthenticationExpired => Self::UNAUTHENTICATED,
            RealtimeHubError::Superseded => Self::SUPERSEDED,
            RealtimeHubError::Closed => Self::CLOSED,
        }
    }
}
fn optional_literal<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Publish {
        instance_id: String,
        project_id: String,
        version: String,
        snapshot: Box<NowSnapshotData>,
    },
    Subscribe {
        project_id: String,
        #[serde(default, deserialize_with = "optional_literal")]
        instance_id: Option<String>,
        #[serde(default, deserialize_with = "optional_literal")]
        version: Option<String>,
    },
    Heartbeat {},
}
struct Filter {
    project: String,
    instance: Option<String>,
    version: Option<String>,
}
impl Filter {
    fn validate(
        project: String,
        instance: Option<String>,
        version: Option<String>,
    ) -> Result<Self, Failure> {
        if let Some(id) = &instance {
            InstanceInventory::new(id.clone(), vec![]).map_err(|_| Failure::INVALID)?;
        }
        if let Some(v) = &version {
            InstanceProjectVersions::new(project.clone(), vec![v.clone()])
                .map_err(|_| Failure::INVALID)?;
        }
        // Authorizing the project validates it, including for unfiltered subscriptions.
        Ok(Self {
            project,
            instance,
            version,
        })
    }
    fn includes(&self, channel: &PresenceChannel) -> bool {
        self.instance
            .as_deref()
            .is_none_or(|s| s == channel.instance_id())
            && self
                .version
                .as_deref()
                .is_none_or(|s| s == channel.version())
    }
}
struct BoundedFrame {
    bytes: Vec<u8>,
    cap: usize,
    exceeded: bool,
}
impl Write for BoundedFrame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > self.cap)
        {
            self.exceeded = true;
            return Err(io::Error::other("realtime frame too large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn encode<T: Serialize>(value: &T, cap: usize) -> Result<String, Failure> {
    let mut writer = BoundedFrame {
        bytes: Vec::new(),
        cap,
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(if writer.exceeded {
            Failure::TOO_LARGE
        } else {
            Failure::INVALID
        });
    }
    String::from_utf8(writer.bytes).map_err(|_| Failure::INVALID)
}
#[derive(Serialize)]
struct Welcome {
    r#type: &'static str,
    heartbeat_timeout_ns: String,
}
#[derive(Serialize)]
struct Snapshot<'a> {
    r#type: &'static str,
    #[serde(flatten)]
    replay: &'a super::RealtimeHubReplay,
}
#[derive(Serialize)]
struct Notice {
    r#type: &'static str,
    code: &'static str,
}
enum Frame {
    Command(Command),
    Transport,
    Closed,
}
enum Role {
    Publisher {
        channel: PresenceChannel,
        handle: RealtimePublisherHandle,
    },
    Subscriber {
        filter: Filter,
        subscription: RealtimeProjectSubscription,
    },
}
enum Event {
    Frame(Option<Result<Message, axum::Error>>),
    Signal(Result<(), RealtimeHubSignalError>),
    Inactive(RealtimeHubError),
    Ping,
    Lapsed,
    Shutdown,
}
struct Connection {
    socket: WebSocket,
    route: Arc<RouteState>,
    raw: Zeroizing<String>,
    auth_expiry: Instant,
    last_seen: Instant,
    /// A send was cut off mid-frame; the socket cannot carry an error notice.
    write_incomplete: bool,
}
impl Connection {
    async fn run(mut self) {
        let Err(failure) = self.serve().await else {
            return;
        };
        if self.write_incomplete {
            return;
        }
        let end = Instant::now() + self.route.config.operation_timeout;
        let notice = Notice {
            r#type: "error",
            code: failure.code,
        };
        let Ok(text) = encode(&notice, self.route.config.outbound_bytes.get()) else {
            return;
        };
        let _ = timeout_at(end, async {
            self.socket.send(Message::Text(text.into())).await?;
            self.socket
                .send(Message::Close(Some(CloseFrame {
                    code: failure.close,
                    reason: failure.code.into(),
                })))
                .await?;
            // Drive the peer's closing handshake; anything else it sends is discarded.
            while let Some(Ok(message)) = self.socket.next().await {
                if matches!(message, Message::Close(_)) {
                    break;
                }
            }
            Ok::<_, axum::Error>(())
        })
        .await;
    }
    /// The end of one operation: the operation timeout, capped by the token's expiry.
    fn deadline(&self) -> Instant {
        (Instant::now() + self.route.config.operation_timeout).min(self.auth_expiry)
    }
    fn overrun(&self) -> Failure {
        if Instant::now() >= self.auth_expiry {
            Failure::UNAUTHENTICATED
        } else {
            Failure::DEADLINE
        }
    }
    /// When the connection lapses: token expiry, or one TTL without an inbound frame.
    fn expires_at(&self) -> Instant {
        self.auth_expiry.min(self.last_seen + self.route.hub.ttl())
    }
    fn frame(&mut self, frame: Option<Result<Message, axum::Error>>) -> Result<Frame, Failure> {
        self.last_seen = Instant::now();
        match frame {
            Some(Ok(Message::Text(text))) => serde_json::from_str::<MapOnly<Command>>(&text)
                .map(|command| Frame::Command(command.0))
                .map_err(|_| Failure::INVALID),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => Ok(Frame::Transport),
            Some(Ok(Message::Close(_))) | None => Ok(Frame::Closed),
            Some(Ok(Message::Binary(_))) => Err(Failure::INVALID),
            Some(Err(e)) => Err(Failure::socket(e)),
        }
    }
    async fn first_command(&mut self) -> Result<Option<Command>, Failure> {
        loop {
            let frame = self.socket.next().await;
            match self.frame(frame)? {
                Frame::Command(command) => return Ok(Some(command)),
                Frame::Transport => {}
                Frame::Closed => return Ok(None),
            }
        }
    }
    async fn send(&mut self, message: Message) -> Result<(), Failure> {
        self.write_incomplete = true;
        self.socket.send(message).await.map_err(Failure::socket)?;
        self.write_incomplete = false;
        Ok(())
    }
    async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<(), Failure> {
        let text = encode(value, self.route.config.outbound_bytes.get())?;
        self.send(Message::Text(text.into())).await
    }
    async fn welcome(&mut self) -> Result<(), Failure> {
        let welcome = Welcome {
            r#type: "welcome",
            heartbeat_timeout_ns: self.route.hub.ttl().as_nanos().to_string(),
        };
        self.send_json(&welcome).await
    }
    async fn principal(&mut self) -> Result<Principal, Failure> {
        let principal = self.route.principal(&self.raw).await?;
        self.auth_expiry = self.auth_expiry.min(principal.authentication_expiry());
        Ok(principal)
    }
    /// Authorizes the filtered view afresh and sends it; the first replay subscribes and
    /// sends the welcome first.
    async fn replay(
        &mut self,
        filter: &Filter,
        subscribe: bool,
    ) -> Result<Option<RealtimeProjectSubscription>, Failure> {
        let principal = self.principal().await?;
        let route = self.route.clone();
        let project = route
            .control
            .now_project(&principal, &filter.project, PresenceOp::Read)
            .await?;
        let subscription = match subscribe {
            true => Some(route.hub.subscribe(&project)?),
            false => None,
        };
        let mut channels = Vec::new();
        for channel in route.hub.candidates(&project)? {
            if filter.includes(&channel) {
                channels.push(
                    route
                        .control
                        .now_channel(&principal, &channel, PresenceOp::Read)
                        .await?,
                );
            }
        }
        let replay = route.hub.replay(project, channels)?;
        if subscribe {
            self.welcome().await?;
        }
        self.send_json(&Snapshot {
            r#type: "snapshot",
            replay: &replay,
        })
        .await?;
        Ok(subscription)
    }
    /// BB-D5: a heartbeat re-authorizes the project; it never replays.
    async fn heartbeat(&mut self, project: &str) -> Result<(), Failure> {
        let principal = self.principal().await?;
        self.route
            .control
            .now_project(&principal, project, PresenceOp::Read)
            .await?;
        Ok(())
    }
    async fn publish(
        &mut self,
        channel: &PresenceChannel,
        snapshot: NowSnapshotData,
        handle: Option<&RealtimePublisherHandle>,
    ) -> Result<Option<RealtimePublisherHandle>, Failure> {
        let principal = self.principal().await?;
        let proof = self
            .route
            .control
            .now_channel(&principal, channel, PresenceOp::Publish)
            .await?;
        if let Some(handle) = handle {
            handle.publish(proof, snapshot)?;
            return Ok(None);
        }
        let handle = self.route.hub.open_publisher(proof, snapshot)?;
        self.welcome().await?;
        Ok(Some(handle))
    }
    async fn serve(&mut self) -> Result<(), Failure> {
        let hub = self.route.hub.clone();
        let first = tokio::select! {
            first = timeout_at(self.deadline(), self.first_command()) => Some(first),
            () = hub.shutdown().cancelled() => None,
        };
        let first = first
            .ok_or(Failure::CLOSED)?
            .unwrap_or_else(|_| Err(self.overrun()))?;
        let mut role = match first {
            None => return Ok(()),
            Some(Command::Publish {
                instance_id,
                project_id,
                version,
                snapshot,
            }) => {
                let channel = PresenceChannel::new(&instance_id, &project_id, &version)?;
                let handle = timeout_at(self.deadline(), self.publish(&channel, *snapshot, None))
                    .await
                    .unwrap_or_else(|_| Err(self.overrun()))?
                    .ok_or(Failure::UNAVAILABLE)?;
                Role::Publisher { channel, handle }
            }
            Some(Command::Subscribe {
                project_id,
                instance_id,
                version,
            }) => {
                let filter = Filter::validate(project_id, instance_id, version)?;
                let subscription = timeout_at(self.deadline(), self.replay(&filter, true))
                    .await
                    .unwrap_or_else(|_| Err(self.overrun()))?
                    .ok_or(Failure::UNAVAILABLE)?;
                Role::Subscriber {
                    filter,
                    subscription,
                }
            }
            Some(Command::Heartbeat {}) => return Err(Failure::INVALID),
        };
        let period = hub.ttl() / 3;
        let mut ping = tokio::time::interval_at(Instant::now() + period, period);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let lapse = tokio::time::sleep_until(self.expires_at());
            let event = match &mut role {
                Role::Publisher { handle, .. } => tokio::select! {
                    frame = self.socket.next() => Event::Frame(frame),
                    reason = handle.wait_inactive() => Event::Inactive(reason),
                    _ = ping.tick() => Event::Ping,
                    () = lapse => Event::Lapsed,
                    () = hub.shutdown().cancelled() => Event::Shutdown,
                },
                Role::Subscriber { subscription, .. } => tokio::select! {
                    frame = self.socket.next() => Event::Frame(frame),
                    signal = subscription.recv() => Event::Signal(signal),
                    _ = ping.tick() => Event::Ping,
                    () = lapse => Event::Lapsed,
                    () = hub.shutdown().cancelled() => Event::Shutdown,
                },
            };
            match event {
                Event::Frame(frame) => {
                    let frame = match self.frame(frame)? {
                        Frame::Closed => return Ok(()),
                        frame => frame,
                    };
                    if let Role::Publisher { handle, .. } = &role {
                        handle.seen()?;
                    }
                    match (&role, frame) {
                        (_, Frame::Transport) => {}
                        (
                            Role::Subscriber { filter, .. },
                            Frame::Command(Command::Heartbeat {}),
                        ) => {
                            timeout_at(self.deadline(), self.heartbeat(&filter.project))
                                .await
                                .unwrap_or_else(|_| Err(self.overrun()))?;
                        }
                        (
                            Role::Publisher { channel, handle },
                            Frame::Command(Command::Publish {
                                instance_id,
                                project_id,
                                version,
                                snapshot,
                            }),
                        ) => {
                            if channel
                                != &PresenceChannel::new(&instance_id, &project_id, &version)?
                            {
                                return Err(Failure::INVALID);
                            }
                            timeout_at(
                                self.deadline(),
                                self.publish(channel, *snapshot, Some(handle)),
                            )
                            .await
                            .unwrap_or_else(|_| Err(self.overrun()))?;
                        }
                        _ => return Err(Failure::INVALID),
                    }
                }
                Event::Signal(Ok(())) => {
                    let Role::Subscriber { filter, .. } = &role else {
                        return Err(Failure::UNAVAILABLE);
                    };
                    timeout_at(self.deadline(), self.replay(filter, false))
                        .await
                        .unwrap_or_else(|_| Err(self.overrun()))?;
                }
                Event::Signal(Err(RealtimeHubSignalError::Lagged)) => {
                    return Err(Failure::BACKPRESSURE);
                }
                Event::Signal(Err(RealtimeHubSignalError::Closed)) | Event::Shutdown => {
                    return Err(Failure::CLOSED);
                }
                Event::Inactive(reason) => return Err(reason.into()),
                Event::Ping => {
                    timeout_at(
                        self.deadline(),
                        self.send(Message::Ping(Default::default())),
                    )
                    .await
                    .unwrap_or_else(|_| Err(self.overrun()))?;
                }
                Event::Lapsed => {
                    return Err(if Instant::now() >= self.auth_expiry {
                        Failure::UNAUTHENTICATED
                    } else {
                        Failure::CLOSED
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codec_optional_filters_are_independent_and_null_is_not_absence() {
        let a = "01D39ZY06FGSCTVN4T2V9PKHFZ";
        for suffix in [
            "",
            ",\"instance_id\":\"station\"",
            ",\"version\":\"branch/ação\"",
            ",\"instance_id\":\"station\",\"version\":\"main\"",
        ] {
            let text = format!("{{\"op\":\"subscribe\",\"project_id\":\"{a}\"{suffix}}}");
            let Command::Subscribe {
                project_id,
                instance_id,
                version,
            } = serde_json::from_str::<MapOnly<Command>>(&text).unwrap().0
            else {
                panic!()
            };
            assert!(Filter::validate(project_id, instance_id, version).is_ok());
        }
        for raw in [
            r#"{"op":"heartbeat","extra":1}"#,
            r#"{"op":"heartbeat","op":"heartbeat"}"#,
            r#"{"op":"subscribe","project_id":"a","instance_id":null}"#,
            r#"{"op":"subscribe","project_id":"a","version":null}"#,
            r#"{"op":"subscribe","project_id":"a","project_id":"a"}"#,
            r#"{"op":"publish","instance_id":"s","project_id":"a","version":"main"}"#,
        ] {
            assert!(
                serde_json::from_str::<MapOnly<Command>>(raw).is_err(),
                "{raw}"
            );
        }
        for raw in [
            r#"["heartbeat"]"#,
            r#"["subscribe","01D39ZY06FGSCTVN4T2V9PKHFZ",null,null]"#,
            r#"["publish","s","01D39ZY06FGSCTVN4T2V9PKHFZ","main",{}]"#,
        ] {
            assert!(serde_json::from_str::<MapOnly<Command>>(raw).is_err());
        }
        assert!(Filter::validate(a.into(), Some("".into()), None).is_err());
        assert!(Filter::validate(a.into(), None, Some("".into())).is_err());
        assert!(Filter::validate(a.into(), None, Some(" main".into())).is_err());
    }
    #[test]
    fn bounded_whole_frame_and_finite_errors() {
        let value = Notice {
            r#type: "error",
            code: "forbidden",
        };
        let text = encode(&value, 1024).unwrap();
        assert_eq!(encode(&value, text.len()).unwrap(), text);
        assert_eq!(
            encode(&value, text.len() - 1).unwrap_err(),
            Failure::TOO_LARGE
        );
        for failure in [
            Failure::INVALID,
            Failure::TOO_LARGE,
            Failure::BACKPRESSURE,
            Failure::UNAUTHENTICATED,
        ] {
            let bytes = encode(
                &Notice {
                    r#type: "error",
                    code: failure.code,
                },
                1024,
            )
            .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&bytes)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .len(),
                2
            );
        }
    }
}
