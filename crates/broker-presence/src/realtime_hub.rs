//! The live Now view: one slot per publishing channel, project invalidation signals and
//! authorized replays.
//!
//! A slot lives until `min(token expiry, last inbound frame + ttl)`. One maintenance task
//! ends lapsed slots; the hub closes through its [`CancellationToken`].
use broker_control::{
    Error, InstanceOwner, NowChannelAccess, NowProjectAccess, NowReadMask, PresenceChannel,
};
use broker_now_wire::NowSnapshotData;
use serde::{Serialize, Serializer, ser::SerializeStruct};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};
use tokio::{
    sync::{Notify, broadcast, watch},
    time::Instant,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealtimeHubError {
    Authorization(Error),
    InvalidContext,
    OwnerConflict,
    AuthenticationExpired,
    Superseded,
    /// The slot lapsed (no inbound frame within the TTL) or the hub closed.
    Closed,
}
impl From<Error> for RealtimeHubError {
    fn from(e: Error) -> Self {
        Self::Authorization(e)
    }
}
impl fmt::Display for RealtimeHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authorization(_) => "Now authorization failed",
            Self::InvalidContext => "invalid realtime context",
            Self::OwnerConflict => "realtime publisher owner conflict",
            Self::AuthenticationExpired => "realtime publication authentication expired",
            Self::Superseded => "realtime publication superseded",
            Self::Closed => "realtime publication closed",
        })
    }
}
impl std::error::Error for RealtimeHubError {}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealtimeHubSignalError {
    Lagged,
    Closed,
}
impl fmt::Display for RealtimeHubSignalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lagged => "realtime signals lagged",
            Self::Closed => "realtime signals closed",
        })
    }
}
impl std::error::Error for RealtimeHubSignalError {}

struct Slot {
    /// Tells this publication apart from a later one on the same channel.
    id: u64,
    owner: InstanceOwner,
    /// The publishing person's display name.
    person: Option<Arc<str>>,
    snapshot: Arc<NowSnapshotData>,
    auth_expiry: Instant,
    /// `min(auth_expiry, last_seen + ttl)`.
    expires_at: Instant,
    ended: watch::Sender<Option<RealtimeHubError>>,
}
impl Slot {
    fn live(&self, now: Instant) -> bool {
        now < self.expires_at
    }
    fn seen(&mut self, now: Instant, ttl: Duration) {
        self.expires_at = self.auth_expiry.min(now + ttl);
    }
    fn lapse(&self, now: Instant) -> RealtimeHubError {
        if now >= self.auth_expiry {
            RealtimeHubError::AuthenticationExpired
        } else {
            RealtimeHubError::Closed
        }
    }
}

#[derive(Default)]
struct State {
    slots: BTreeMap<PresenceChannel, Slot>,
    groups: BTreeMap<String, broadcast::Sender<()>>,
    next_id: u64,
}
impl State {
    fn signal(&self, project: &str) {
        if let Some(sender) = self.groups.get(project) {
            let _ = sender.send(());
        }
    }
    fn prune_group(&mut self, project: &str) {
        if self
            .groups
            .get(project)
            .is_some_and(|sender| sender.receiver_count() == 0)
            && !self.slots.keys().any(|c| c.project_id() == project)
        {
            self.groups.remove(project);
        }
    }
    fn remove(&mut self, channel: &PresenceChannel, reason: RealtimeHubError) {
        if let Some(slot) = self.slots.remove(channel) {
            slot.ended.send_replace(Some(reason));
            self.signal(channel.project_id());
            self.prune_group(channel.project_id());
        }
    }
    /// Ends every lapsed slot and returns the next expiry.
    fn expire(&mut self, now: Instant) -> Option<Instant> {
        let lapsed: Vec<_> = self
            .slots
            .iter()
            .filter(|(_, slot)| !slot.live(now))
            .map(|(channel, slot)| (channel.clone(), slot.lapse(now)))
            .collect();
        for (channel, reason) in lapsed {
            self.remove(&channel, reason);
        }
        self.slots.values().map(|slot| slot.expires_at).min()
    }
}

/// Live once constructed: [`RealtimeHub::close`] ends every slot and subscription and joins
/// the maintenance and connection tasks.
pub struct RealtimeHub {
    state: Mutex<State>,
    ttl: Duration,
    capacity: usize,
    changed: Arc<Notify>,
    shutdown: CancellationToken,
    pub(crate) tasks: TaskTracker,
}
impl RealtimeHub {
    /// Slots lapse `ttl` after their last inbound frame. Needs a Tokio runtime.
    pub fn new(ttl: Duration, broadcast_capacity: NonZeroUsize) -> Result<Arc<Self>, Error> {
        if !crate::http::valid_timeout(ttl)
            || broadcast_capacity.get() > usize::MAX >> 1
            || tokio::runtime::Handle::try_current().is_err()
        {
            return Err(Error::configuration());
        }
        let hub = Arc::new(Self {
            state: Mutex::default(),
            ttl,
            capacity: broadcast_capacity.get(),
            changed: Arc::default(),
            shutdown: CancellationToken::new(),
            tasks: TaskTracker::new(),
        });
        hub.tasks.spawn(maintain(
            Arc::downgrade(&hub),
            hub.changed.clone(),
            hub.shutdown.clone(),
        ));
        Ok(hub)
    }
    pub fn ttl(&self) -> Duration {
        self.ttl
    }
    pub fn is_closed(&self) -> bool {
        self.shutdown.is_cancelled()
    }
    pub(crate) fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }
    /// Ends every slot and subscription, then waits for the hub's tasks to finish.
    pub async fn close(&self) {
        self.shutdown.cancel();
        {
            let mut state = self.lock();
            for slot in state.slots.values() {
                slot.ended.send_replace(Some(RealtimeHubError::Closed));
            }
            state.slots.clear();
            state.groups.clear();
        }
        self.tasks.close();
        self.tasks.wait().await;
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn open(&self) -> Result<MutexGuard<'_, State>, RealtimeHubError> {
        let state = self.lock();
        if self.is_closed() {
            return Err(RealtimeHubError::Closed);
        }
        Ok(state)
    }
    pub fn open_publisher(
        self: &Arc<Self>,
        proof: NowChannelAccess,
        snapshot: NowSnapshotData,
    ) -> Result<RealtimePublisherHandle, RealtimeHubError> {
        let snapshot = Arc::new(proof.filter_snapshot(snapshot)?);
        let channel = proof.channel().clone();
        let now = Instant::now();
        let mut state = self.open()?;
        if state
            .slots
            .get(&channel)
            .is_some_and(|old| old.live(now) && old.owner != *proof.registered_owner())
        {
            return Err(RealtimeHubError::OwnerConflict);
        }
        state.next_id += 1;
        let id = state.next_id;
        let (ended, receiver) = watch::channel(None);
        let mut slot = Slot {
            id,
            owner: proof.registered_owner().clone(),
            person: proof.person().map(Arc::from),
            snapshot,
            auth_expiry: proof.authentication_expiry(),
            expires_at: now,
            ended,
        };
        slot.seen(now, self.ttl);
        if let Some(old) = state.slots.insert(channel.clone(), slot) {
            old.ended.send_replace(Some(RealtimeHubError::Superseded));
        }
        state.signal(channel.project_id());
        drop(state);
        self.changed.notify_one();
        Ok(RealtimePublisherHandle {
            hub: self.clone(),
            channel,
            id,
            ended: receiver,
        })
    }
    pub fn subscribe(
        self: &Arc<Self>,
        proof: &NowProjectAccess,
    ) -> Result<RealtimeProjectSubscription, RealtimeHubError> {
        proof.check()?;
        let mut state = self.open()?;
        let receiver = state
            .groups
            .entry(proof.project_id().into())
            .or_insert_with(|| broadcast::channel(self.capacity).0)
            .subscribe();
        Ok(RealtimeProjectSubscription {
            hub: self.clone(),
            project: proof.project_id().into(),
            receiver: Some(receiver),
        })
    }
    /// The live channels of an authorized project; metadata only, never DATA.
    pub(crate) fn candidates(
        &self,
        proof: &NowProjectAccess,
    ) -> Result<Vec<PresenceChannel>, RealtimeHubError> {
        proof.check()?;
        let now = Instant::now();
        let state = self.open()?;
        Ok(state
            .slots
            .iter()
            .filter(|(channel, slot)| channel.project_id() == proof.project_id() && slot.live(now))
            .map(|(channel, _)| channel.clone())
            .collect())
    }
    pub fn replay(
        &self,
        project: NowProjectAccess,
        channels: Vec<NowChannelAccess>,
    ) -> Result<RealtimeHubReplay, RealtimeHubError> {
        project.check()?;
        let mut unique = BTreeSet::new();
        for proof in &channels {
            proof.check()?;
            if proof.project_id() != project.project_id() || !unique.insert(proof.channel()) {
                return Err(RealtimeHubError::InvalidContext);
            }
        }
        let now = Instant::now();
        let state = self.open()?;
        let mut instances = Vec::new();
        for (index, proof) in channels.iter().enumerate() {
            if let Some(slot) = state.slots.get(proof.channel()).filter(|s| s.live(now)) {
                if slot.owner != *proof.registered_owner() {
                    return Err(RealtimeHubError::OwnerConflict);
                }
                instances.push(RealtimeHubInstance {
                    channel: proof.channel().clone(),
                    person: slot.person.clone(),
                    snapshot: slot.snapshot.clone(),
                    proof_index: index,
                });
            }
        }
        drop(state);
        instances
            .sort_by(|a, b| (a.instance_id(), a.version()).cmp(&(b.instance_id(), b.version())));
        Ok(RealtimeHubReplay {
            project,
            channels,
            instances,
        })
    }
}
impl Drop for RealtimeHub {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}
async fn maintain(hub: Weak<RealtimeHub>, changed: Arc<Notify>, shutdown: CancellationToken) {
    loop {
        let Some(live) = hub.upgrade() else {
            return;
        };
        let next = live.lock().expire(Instant::now());
        // Hold no reference while waiting, so dropping the last handle closes the hub.
        drop(live);
        let lapse = async {
            match next {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = changed.notified() => {}
            () = lapse => {}
        }
    }
}

/// One publication; dropping it withdraws the slot.
pub struct RealtimePublisherHandle {
    hub: Arc<RealtimeHub>,
    channel: PresenceChannel,
    id: u64,
    ended: watch::Receiver<Option<RealtimeHubError>>,
}
impl RealtimePublisherHandle {
    /// This publication's slot, ending it first if it has lapsed.
    fn slot<'a>(
        &self,
        state: &'a mut State,
        now: Instant,
    ) -> Result<&'a mut Slot, RealtimeHubError> {
        if let Some(reason) = self.ended.borrow().clone() {
            return Err(reason);
        }
        let live = match state.slots.get(&self.channel) {
            Some(slot) if slot.id == self.id => slot.live(now).then_some(()).ok_or(slot.lapse(now)),
            _ => return Err(RealtimeHubError::Superseded),
        };
        if let Err(reason) = live {
            state.remove(&self.channel, reason.clone());
            return Err(reason);
        }
        state
            .slots
            .get_mut(&self.channel)
            .ok_or(RealtimeHubError::Superseded)
    }
    /// Replaces the snapshot and counts as an inbound frame.
    pub fn publish(
        &self,
        proof: NowChannelAccess,
        snapshot: NowSnapshotData,
    ) -> Result<(), RealtimeHubError> {
        if proof.channel() != &self.channel {
            return Err(RealtimeHubError::InvalidContext);
        }
        let snapshot = Arc::new(proof.filter_snapshot(snapshot)?);
        let now = Instant::now();
        let mut state = self.hub.open()?;
        let slot = self.slot(&mut state, now)?;
        if slot.owner != *proof.registered_owner() {
            return Err(RealtimeHubError::OwnerConflict);
        }
        slot.snapshot = snapshot;
        slot.auth_expiry = proof.authentication_expiry();
        slot.seen(now, self.hub.ttl);
        state.signal(self.channel.project_id());
        Ok(())
    }
    /// Records an inbound frame from the publisher (any frame, including Pong).
    pub fn seen(&self) -> Result<(), RealtimeHubError> {
        let now = Instant::now();
        let mut state = self.hub.open()?;
        self.slot(&mut state, now)?.seen(now, self.hub.ttl);
        Ok(())
    }
    pub fn check_active(&self) -> Result<(), RealtimeHubError> {
        let mut state = self.hub.open()?;
        self.slot(&mut state, Instant::now()).map(|_| ())
    }
    pub async fn wait_inactive(&self) -> RealtimeHubError {
        let mut ended = self.ended.clone();
        match ended.wait_for(Option::is_some).await {
            Ok(reason) => reason.clone().unwrap_or(RealtimeHubError::Closed),
            Err(_) => RealtimeHubError::Closed,
        }
    }
}
impl Drop for RealtimePublisherHandle {
    fn drop(&mut self) {
        let mut state = self.hub.lock();
        if state
            .slots
            .get(&self.channel)
            .is_some_and(|slot| slot.id == self.id)
        {
            state.remove(&self.channel, RealtimeHubError::Closed);
        }
    }
}

/// Unit invalidations only. Every replay needs fresh authorization.
pub struct RealtimeProjectSubscription {
    hub: Arc<RealtimeHub>,
    project: String,
    receiver: Option<broadcast::Receiver<()>>,
}
impl RealtimeProjectSubscription {
    pub async fn recv(&mut self) -> Result<(), RealtimeHubSignalError> {
        let receiver = self
            .receiver
            .as_mut()
            .ok_or(RealtimeHubSignalError::Closed)?;
        receiver.recv().await.map_err(|e| match e {
            broadcast::error::RecvError::Lagged(_) => RealtimeHubSignalError::Lagged,
            broadcast::error::RecvError::Closed => RealtimeHubSignalError::Closed,
        })
    }
}
impl Drop for RealtimeProjectSubscription {
    fn drop(&mut self) {
        self.receiver.take();
        self.hub.lock().prune_group(&self.project);
    }
}

/// Instance metadata; the snapshot is only reachable through the masked serialization.
pub struct RealtimeHubInstance {
    channel: PresenceChannel,
    person: Option<Arc<str>>,
    snapshot: Arc<NowSnapshotData>,
    proof_index: usize,
}
impl RealtimeHubInstance {
    pub fn instance_id(&self) -> &str {
        self.channel.instance_id()
    }
    pub fn version(&self) -> &str {
        self.channel.version()
    }
    /// The display name of the person whose installation publishes this instance.
    pub fn person(&self) -> Option<&str> {
        self.person.as_deref()
    }
}
/// A project view, serialized with the intersection of the project and channel read masks.
pub struct RealtimeHubReplay {
    project: NowProjectAccess,
    channels: Vec<NowChannelAccess>,
    instances: Vec<RealtimeHubInstance>,
}
impl RealtimeHubReplay {
    pub fn project_id(&self) -> &str {
        self.project.project_id()
    }
    pub fn instances(&self) -> &[RealtimeHubInstance] {
        &self.instances
    }
}
impl Serialize for RealtimeHubReplay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut view = serializer.serialize_struct("RealtimeHubReplay", 2)?;
        view.serialize_field("project_id", self.project_id())?;
        view.serialize_field("instances", &InstanceViews(self))?;
        view.end()
    }
}
struct InstanceViews<'a>(&'a RealtimeHubReplay);
impl Serialize for InstanceViews<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.instances.len()))?;
        for instance in &self.0.instances {
            seq.serialize_element(&InstanceView {
                instance,
                project: self.0.project.read_mask(),
                channel: self.0.channels[instance.proof_index].read_mask(),
            })?;
        }
        seq.end()
    }
}
struct InstanceView<'a> {
    instance: &'a RealtimeHubInstance,
    project: NowReadMask,
    channel: NowReadMask,
}
impl Serialize for InstanceView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut view = serializer.serialize_struct("RealtimeHubInstance", 4)?;
        view.serialize_field("instance_id", self.instance.instance_id())?;
        view.serialize_field("version", self.instance.version())?;
        match self.instance.person() {
            Some(person) => view.serialize_field("person", person)?,
            None => view.skip_field("person")?,
        }
        view.serialize_field(
            "now",
            &self.instance.snapshot.masked_view(
                self.project.task && self.channel.task,
                self.project.memory && self.channel.memory,
                self.project.knowledge && self.channel.knowledge,
            ),
        )?;
        view.end()
    }
}
broker_security::redacted!(
    RealtimeHub,
    RealtimePublisherHandle,
    RealtimeProjectSubscription,
    RealtimeHubInstance,
    RealtimeHubReplay
);

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn configuration_and_close() {
        for (ttl, capacity) in [
            (Duration::ZERO, 1),
            (Duration::MAX, 1),
            (Duration::from_secs(1), usize::MAX),
        ] {
            assert!(RealtimeHub::new(ttl, NonZeroUsize::new(capacity).unwrap()).is_err());
        }
        let hub = RealtimeHub::new(Duration::from_secs(1), NonZeroUsize::new(1).unwrap()).unwrap();
        let weak = Arc::downgrade(&hub);
        assert!(!hub.is_closed());
        hub.close().await;
        assert!(hub.is_closed());
        drop(hub);
        assert!(weak.upgrade().is_none());
        // Dropping an open hub stops its maintenance task.
        let hub = RealtimeHub::new(Duration::from_secs(1), NonZeroUsize::new(1).unwrap()).unwrap();
        let tasks = hub.tasks.clone();
        drop(hub);
        tasks.close();
        tokio::time::timeout(Duration::from_secs(1), tasks.wait())
            .await
            .unwrap();
    }
    #[test]
    fn hub_needs_a_runtime() {
        assert!(RealtimeHub::new(Duration::from_secs(1), NonZeroUsize::new(1).unwrap()).is_err());
    }
}
