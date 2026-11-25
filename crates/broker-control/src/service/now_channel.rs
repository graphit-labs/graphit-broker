use super::{
    PostgresControlStore, PostgresInstanceInventories, PostgresLocalBearerVerifier,
    PostgresResourceGrants, bounded_deadline,
};
use crate::{
    AuthorizedNowProjectSubscriber, AuthorizedNowPublisher, AuthorizedNowSubscriber,
    BrokerAccessVerifier, BrokerPresenceAuthorizationError, ControlError,
    NowChannelAuthorizationError as Error, PresenceAuthorizationError, PresenceCapability,
    PresenceChannel,
    instance_registry::canonical_project_id,
    now_channel::{AuthorizedChannel, ChannelPrincipal, NowAuthorization},
};
use std::{fmt, num::NonZeroUsize, time::Instant};
enum Authentication<'a> {
    Native(&'a BrokerAccessVerifier),
    Local(PostgresLocalBearerVerifier<'a>),
}
impl Authentication<'_> {
    fn control(&self, e: ControlError) -> Error {
        match self {
            Self::Native(_) => Error::Native(e.into()),
            Self::Local(_) => Error::Local(e.into()),
        }
    }
}
/// Explicit Native or opaque factory; borrows the actual store and verifier.
/// ```
/// use broker_control::{BrokerAccessVerifier,NowChannelAuthorizationError,PostgresControlStore,PostgresNowChannelAuthorizer};
/// use std::num::NonZeroUsize;
/// fn configured<'a>(store:&'a PostgresControlStore,verifier:&'a BrokerAccessVerifier,n:NonZeroUsize)->Result<PostgresNowChannelAuthorizer<'a>,NowChannelAuthorizationError> {
///     store.broker_now_channel_authorizer(verifier,n,n)
/// }
/// ```
/// ```compile_fail
/// fn escape(store:&broker_control::PostgresControlStore,verifier:&broker_control::BrokerAccessVerifier)->broker_control::PostgresNowChannelAuthorizer<'static> {
///     let n=std::num::NonZeroUsize::new(4096).unwrap(); store.broker_now_channel_authorizer(verifier,n,n).unwrap()
/// }
/// ```
/// ```compile_fail
/// async fn escape(store:&broker_control::PostgresControlStore,verifier:&broker_control::BrokerAccessVerifier,raw:&str)->broker_control::AuthorizedNowProjectSubscriber<'static> {
///     let n=std::num::NonZeroUsize::new(4096).unwrap();store.broker_now_channel_authorizer(verifier,n,n).unwrap().authorize_subscriber_project(raw,&[],"01ARZ3NDEKTSV4RRFFQ69G5FAV",std::time::Instant::now()).await.unwrap()
/// }
/// ```
pub struct PostgresNowChannelAuthorizer<'a> {
    owner: &'a PostgresControlStore,
    authentication: Authentication<'a>,
    grants: PostgresResourceGrants<'a>,
    inventories: PostgresInstanceInventories<'a>,
}
impl fmt::Debug for PostgresNowChannelAuthorizer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PostgresNowChannelAuthorizer([REDACTED])")
    }
}
impl PostgresControlStore {
    pub fn broker_now_channel_authorizer<'a>(
        &'a self,
        verifier: &'a BrokerAccessVerifier,
        grants_json_bytes: NonZeroUsize,
        inventory_json_bytes: NonZeroUsize,
    ) -> Result<PostgresNowChannelAuthorizer<'a>, Error> {
        Ok(PostgresNowChannelAuthorizer {
            owner: self,
            authentication: Authentication::Native(verifier),
            grants: self
                .resource_grants(grants_json_bytes)
                .map_err(|e| Error::Native(BrokerPresenceAuthorizationError::from(e)))?,
            inventories: self.instance_inventories(inventory_json_bytes)?,
        })
    }
    pub fn local_now_channel_authorizer<'a>(
        &'a self,
        audience: &'a str,
        identity_json_bytes: NonZeroUsize,
        grants_json_bytes: NonZeroUsize,
        inventory_json_bytes: NonZeroUsize,
    ) -> Result<PostgresNowChannelAuthorizer<'a>, Error> {
        Ok(PostgresNowChannelAuthorizer {
            owner: self,
            authentication: Authentication::Local(
                self.local_bearer_verifier(audience, identity_json_bytes)
                    .map_err(|e| Error::Local(PresenceAuthorizationError::from(e)))?,
            ),
            grants: self
                .resource_grants(grants_json_bytes)
                .map_err(|e| Error::Local(PresenceAuthorizationError::from(e)))?,
            inventories: self.instance_inventories(inventory_json_bytes)?,
        })
    }
}
impl<'a> PostgresNowChannelAuthorizer<'a> {
    async fn authorize_project(
        &self,
        raw: &str,
        scopes: &[String],
        project_id: &str,
        cap: PresenceCapability,
        original: Instant,
    ) -> Result<NowAuthorization<'a>, Error> {
        let end = bounded_deadline(original, self.owner.budgets.operation_timeout)
            .map_err(|e| self.authentication.control(e))?;
        if !canonical_project_id(project_id) {
            return Err(Error::InvalidProject);
        }
        let principal = match &self.authentication {
            Authentication::Native(verifier) => ChannelPrincipal::Native(
                verifier
                    .verify(raw, scopes, end)
                    .map_err(|e| Error::Native(e.into()))?,
            ),
            Authentication::Local(verifier) => ChannelPrincipal::Local(
                verifier
                    .verify(raw, scopes, end)
                    .await
                    .map_err(|e| Error::Local(e.into()))?,
            ),
        };
        let proof = NowAuthorization::new(principal, project_id, end)?;
        // The qualified SQL producers own timeout/COMMIT outcomes. Do not wrap
        // these reads in another timeout or replay an uncertain operation.
        let grants = self
            .grants
            .read(end)
            .await
            .map_err(|e| match &proof.principal {
                ChannelPrincipal::Native(_) => Error::Native(e.into()),
                ChannelPrincipal::Local(_) => Error::Local(e.into()),
            })?;
        proof.authorize_policy(&grants, cap)
    }
    async fn authorize_channel(
        &self,
        raw: &str,
        scopes: &[String],
        channel: &PresenceChannel,
        cap: PresenceCapability,
        original: Instant,
    ) -> Result<AuthorizedChannel<'a>, Error> {
        let authorization = self
            .authorize_project(raw, scopes, channel.project_id(), cap, original)
            .await?;
        let snapshot = self
            .inventories
            .read(channel.instance_id(), authorization.end)
            .await?;
        authorization.authorize_registered_channel(channel, cap, snapshot)
    }
    pub async fn authorize_publish(
        &self,
        raw: &str,
        required_scopes: &[String],
        channel: &PresenceChannel,
        original: Instant,
    ) -> Result<AuthorizedNowPublisher<'a>, Error> {
        Ok(AuthorizedNowPublisher {
            inner: self
                .authorize_channel(
                    raw,
                    required_scopes,
                    channel,
                    PresenceCapability::Publish,
                    original,
                )
                .await?,
        })
    }
    pub async fn authorize_read(
        &self,
        raw: &str,
        required_scopes: &[String],
        channel: &PresenceChannel,
        original: Instant,
    ) -> Result<AuthorizedNowSubscriber<'a>, Error> {
        Ok(AuthorizedNowSubscriber {
            inner: self
                .authorize_channel(
                    raw,
                    required_scopes,
                    channel,
                    PresenceCapability::Read,
                    original,
                )
                .await?,
        })
    }
    pub async fn authorize_subscriber_project(
        &self,
        raw: &str,
        required_scopes: &[String],
        project_id: &str,
        original: Instant,
    ) -> Result<AuthorizedNowProjectSubscriber<'a>, Error> {
        Ok(AuthorizedNowProjectSubscriber {
            authorization: self
                .authorize_project(
                    raw,
                    required_scopes,
                    project_id,
                    PresenceCapability::Read,
                    original,
                )
                .await?,
        })
    }
}
