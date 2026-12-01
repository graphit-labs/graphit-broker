//! Now channels: Presence on one project, narrowed to the modules the caller may read.
use crate::{
    Action, Capability, Control, InstanceOwner, Module, PresenceOp, Principal,
    error::Error,
    instance_registry::{canonical_instance_id, canonical_project_id, canonical_version},
};
use broker_now_wire::NowSnapshotData;
use tokio::time::Instant;

/// One installation's publication of one project version.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct PresenceChannel {
    project_id: String,
    instance_id: String,
    version: String,
}
broker_security::redacted!(PresenceChannel);
impl PresenceChannel {
    pub fn new(instance_id: &str, project_id: &str, version: &str) -> Result<Self, Error> {
        if !canonical_instance_id(instance_id)
            || !canonical_project_id(project_id)
            || !canonical_version(version)
        {
            return Err(Error::invalid("invalid_channel", "invalid Now channel"));
        }
        Ok(Self {
            instance_id: instance_id.to_owned(),
            project_id: project_id.to_owned(),
            version: version.to_owned(),
        })
    }
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    pub fn version(&self) -> &str {
        &self.version
    }
}

/// The snapshot sections a subscriber may read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NowReadMask {
    pub task: bool,
    pub memory: bool,
    pub knowledge: bool,
}

/// Presence on one project, valid until the caller's authentication expires.
pub struct NowProjectAccess {
    project_id: String,
    mask: NowReadMask,
    expires_at: Instant,
}
broker_security::redacted!(NowProjectAccess);
impl NowProjectAccess {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    pub fn read_mask(&self) -> NowReadMask {
        self.mask
    }
    pub fn authentication_expiry(&self) -> Instant {
        self.expires_at
    }
    pub fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.expires_at {
            return Err(Error::unauthorized());
        }
        Ok(())
    }
    /// Keeps only the sections the caller may read.
    pub fn filter_snapshot(&self, snapshot: NowSnapshotData) -> Result<NowSnapshotData, Error> {
        self.check()?;
        if snapshot.project_id() != self.project_id {
            return Err(Error::invalid(
                "snapshot_project_mismatch",
                "the snapshot belongs to another project",
            ));
        }
        Ok(snapshot.mask_sections(self.mask.task, self.mask.memory, self.mask.knowledge))
    }
}

/// Presence on one registered channel, with the installation's owner.
pub struct NowChannelAccess {
    pub access: NowProjectAccess,
    channel: PresenceChannel,
    owner: InstanceOwner,
    person: Option<String>,
}
broker_security::redacted!(NowChannelAccess);
impl NowChannelAccess {
    pub fn channel(&self) -> &PresenceChannel {
        &self.channel
    }
    pub fn registered_owner(&self) -> &InstanceOwner {
        &self.owner
    }
    /// The display name of the person this access was granted to.
    pub fn person(&self) -> Option<&str> {
        self.person.as_deref()
    }
    pub fn project_id(&self) -> &str {
        self.access.project_id()
    }
    pub fn read_mask(&self) -> NowReadMask {
        self.access.read_mask()
    }
    pub fn authentication_expiry(&self) -> Instant {
        self.access.authentication_expiry()
    }
    pub fn check(&self) -> Result<(), Error> {
        self.access.check()
    }
    pub fn filter_snapshot(&self, snapshot: NowSnapshotData) -> Result<NowSnapshotData, Error> {
        self.access.filter_snapshot(snapshot)
    }
}

impl Control {
    /// Presence `op` on `project`, with the module sections the caller may read.
    pub async fn now_project(
        &self,
        principal: &Principal,
        project: &str,
        op: PresenceOp,
    ) -> Result<NowProjectAccess, Error> {
        let policy = self
            .authorize(principal, Some(project), Capability::Presence(op))
            .await?;
        let read = |module: Module| {
            crate::control::allows(
                &policy,
                Some(principal),
                Some(project),
                &Capability::Project(module, Action::Read),
            )
        };
        let access = NowProjectAccess {
            project_id: project.to_owned(),
            mask: NowReadMask {
                task: read(Module::Task)?,
                memory: read(Module::Memory)?,
                knowledge: read(Module::Knowledge)?,
            },
            expires_at: principal.authentication_expiry(),
        };
        access.check()?;
        Ok(access)
    }

    /// Presence `op` on a channel its installation registered; publishing also requires
    /// owning the installation.
    pub async fn now_channel(
        &self,
        principal: &Principal,
        channel: &PresenceChannel,
        op: PresenceOp,
    ) -> Result<NowChannelAccess, Error> {
        let access = self
            .now_project(principal, channel.project_id(), op)
            .await?;
        let snapshot = self
            .read_instance(channel.instance_id())
            .await
            .map_err(|e| e.context("authorization_unavailable"))?;
        let not_registered = || Error::forbidden("not_registered", "the channel is not registered");
        let snapshot = snapshot.ok_or_else(not_registered)?;
        if op == PresenceOp::Publish
            && (snapshot.owner.issuer() != principal.issuer()
                || snapshot.owner.subject() != principal.subject())
        {
            return Err(crate::instance_registry::owner_conflict());
        }
        let registered = snapshot.inventory.projects().iter().any(|project| {
            project.project_id() == channel.project_id()
                && project.versions().iter().any(|v| v == channel.version())
        });
        if !registered {
            return Err(not_registered());
        }
        access.check()?;
        Ok(NowChannelAccess {
            access,
            channel: channel.clone(),
            owner: snapshot.owner,
            person: principal.display_name().map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channels_are_canonical() {
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        assert!(PresenceChannel::new("Station._-1", a, "branch/ação").is_ok());
        for (instance, project, version) in [
            ("bad/instance", a, "main"),
            ("station", "friendly", "main"),
            ("station", a, " main "),
        ] {
            assert_eq!(
                PresenceChannel::new(instance, project, version)
                    .unwrap_err()
                    .code,
                "invalid_channel"
            );
        }
    }
}
