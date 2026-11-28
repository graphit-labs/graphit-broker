//! Fresh embeddings and rerank capability admission with retained authentication.
use crate::{
    AdminBrokerSessionError, BrokerAccessError, BrokerAccessVerifier, ControlError,
    LocalBearerVerificationError, ResourceGrantReadError, ResourceGrantSnapshot,
    UpstreamBearerVerifier, VerifiedBrokerAccess, VerifiedLocalBearer,
    flow::now_micros,
    resource_policy::{InvalidPolicy, Policy, Who, inference_cache_scope},
    upstream_oidc::VerifiedUpstreamBearer,
};
use std::{fmt, num::NonZeroUsize, time::Instant};

/// The model capability a request needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelKind {
    Embeddings,
    Rerank,
}
impl ModelKind {
    pub(crate) fn capability(self) -> &'static [u8] {
        match self {
            Self::Embeddings => b"embeddings",
            Self::Rerank => b"rerank",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ModelAdmissionLimits {
    pub identity_json_bytes: NonZeroUsize,
    pub grants_json_bytes: NonZeroUsize,
}
impl ModelAdmissionLimits {
    pub(crate) fn validate(&self, audience: &str, scopes: &[String]) -> Result<(), ControlError> {
        if audience.trim().is_empty() || scopes.iter().any(|s| s.trim().is_empty()) {
            return Err(ControlError::Configuration);
        }
        for cap in [self.identity_json_bytes, self.grants_json_bytes] {
            i64::try_from(cap.get()).map_err(|_| ControlError::Configuration)?;
            cap.get()
                .checked_add(1)
                .and_then(|v| isize::try_from(v).ok())
                .ok_or(ControlError::Configuration)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelAdmissionError {
    Authentication(BrokerAccessError),
    LocalAuthentication(LocalBearerVerificationError),
    Upstream(AdminBrokerSessionError),
    Grants(ResourceGrantReadError),
    Control(ControlError),
    InvalidPolicy,
    Forbidden,
}
impl fmt::Display for ModelAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authentication(_) | Self::LocalAuthentication(_) | Self::Upstream(_) => {
                "model authentication failed"
            }
            Self::Grants(_) | Self::InvalidPolicy => "model authorization unavailable",
            Self::Control(_) => "model admission failed",
            Self::Forbidden => "model capability denied",
        })
    }
}
impl std::error::Error for ModelAdmissionError {}
impl From<BrokerAccessError> for ModelAdmissionError {
    fn from(value: BrokerAccessError) -> Self {
        Self::Authentication(value)
    }
}
impl From<LocalBearerVerificationError> for ModelAdmissionError {
    fn from(value: LocalBearerVerificationError) -> Self {
        Self::LocalAuthentication(value)
    }
}
impl From<ResourceGrantReadError> for ModelAdmissionError {
    fn from(value: ResourceGrantReadError) -> Self {
        Self::Grants(value)
    }
}
impl From<ControlError> for ModelAdmissionError {
    fn from(value: ControlError) -> Self {
        Self::Control(value)
    }
}
impl From<InvalidPolicy> for ModelAdmissionError {
    fn from(_: InvalidPolicy) -> Self {
        Self::InvalidPolicy
    }
}
fn check_deadline(end: Instant) -> Result<(), ModelAdmissionError> {
    if Instant::now() >= end {
        Err(ControlError::Deadline.into())
    } else {
        Ok(())
    }
}

pub(crate) enum ModelIdentity<'v> {
    Anonymous,
    Broker(VerifiedBrokerAccess<'v>),
    Local(VerifiedLocalBearer),
    Upstream(VerifiedUpstreamBearer),
}
impl ModelIdentity<'_> {
    fn who(&self) -> Option<Who<'_>> {
        match self {
            Self::Anonymous => None,
            Self::Broker(p) => Some(Who {
                issuer: p.issuer(),
                subject: p.subject(),
                username: p.username(),
                organization: p.organization(),
                teams: p.teams(),
            }),
            Self::Local(p) => {
                let u = p.current_local_user();
                Some(Who {
                    issuer: u.issuer(),
                    subject: u.subject(),
                    username: Some(u.username()),
                    organization: Some(u.organization()),
                    teams: u.teams(),
                })
            }
            Self::Upstream(p) => Some(Who {
                issuer: p.issuer(),
                subject: &p.profile().subject,
                username: Some(p.username()),
                organization: Some(p.organization()),
                teams: p.teams(),
            }),
        }
    }
    pub(crate) fn check(&mut self, original: Instant) -> Result<(), ModelAdmissionError> {
        // Report an authentication expiry that came before the request deadline as such.
        let cutoff = self.deadline(original);
        if cutoff < original && Instant::now() >= cutoff {
            return Err(match self {
                Self::Anonymous => unreachable!("anonymous has only Original"),
                Self::Broker(_) => BrokerAccessError::Expired.into(),
                Self::Local(_) => LocalBearerVerificationError::Unauthenticated.into(),
                Self::Upstream(_) => {
                    ModelAdmissionError::Upstream(BrokerAccessError::Expired.into())
                }
            });
        }
        check_deadline(original)?;
        match self {
            Self::Anonymous => Ok(()),
            Self::Broker(proof) => Ok(proof.check()?),
            Self::Local(proof) => Ok(proof.finish(now_micros()?)?),
            Self::Upstream(proof) => proof.check().map_err(ModelAdmissionError::Upstream),
        }
    }
    pub(crate) fn deadline(&self, original: Instant) -> Instant {
        match self {
            Self::Anonymous => original,
            Self::Broker(proof) => original.min(proof.authentication_expiry().1),
            Self::Local(proof) => original.min(proof.authentication_expiry().1),
            Self::Upstream(proof) => original.min(proof.expires_mono()),
        }
    }
}

/// One fresh capability observation for one request; the retained authentication
/// stays alive while the model work runs.
pub struct ModelAdmission<'v> {
    identity: ModelIdentity<'v>,
    original: Instant,
    cache_scope: [u8; 32],
}
impl ModelAdmission<'_> {
    pub fn check(&mut self) -> Result<(), ModelAdmissionError> {
        self.identity.check(self.original)
    }
    pub fn deadline(&self) -> Instant {
        self.identity.deadline(self.original)
    }
    /// An opaque per-principal cache partition; never reusable authority.
    pub fn cache_scope(&self) -> [u8; 32] {
        self.cache_scope
    }
}

pub(crate) async fn authenticate_nonlocal<'v>(
    native: &'v BrokerAccessVerifier,
    upstream: Option<&UpstreamBearerVerifier>,
    raw: Option<&str>,
    scopes: &[String],
    original: Instant,
) -> Result<ModelIdentity<'v>, ModelAdmissionError> {
    check_deadline(original)?;
    match raw {
        None => Ok(ModelIdentity::Anonymous),
        Some(raw) => {
            if let Some(verifier) = upstream
                && !verifier
                    .selects_native(raw, original)
                    .map_err(ModelAdmissionError::Upstream)?
            {
                return verifier
                    .verify(raw, original)
                    .await
                    .map(ModelIdentity::Upstream)
                    .map_err(ModelAdmissionError::Upstream);
            }
            Ok(ModelIdentity::Broker(native.verify(raw, scopes, original)?))
        }
    }
}

pub(crate) fn admit<'v>(
    kind: ModelKind,
    mut identity: ModelIdentity<'v>,
    observation: Result<ResourceGrantSnapshot, ResourceGrantReadError>,
    original: Instant,
) -> Result<ModelAdmission<'v>, ModelAdmissionError> {
    let snapshot = match observation {
        Ok(snapshot) => snapshot,
        Err(ResourceGrantReadError::Control(ControlError::Deadline)) => {
            // The wait may have ended at authentication expiry rather than the request
            // deadline; report it through the identity.
            identity.check(original)?;
            return Err(ResourceGrantReadError::Control(ControlError::Deadline).into());
        }
        // An uncertain COMMIT must never be masked by a late identity expiry.
        Err(error) => return Err(error.into()),
    };
    identity.check(original)?;
    let policy = Policy::compile(&snapshot);
    if !policy.allows_inference(identity.who(), kind.capability())? {
        return Err(ModelAdmissionError::Forbidden);
    }
    let cache_scope = inference_cache_scope(identity.who());
    Ok(ModelAdmission {
        identity,
        original,
        cache_scope,
    })
}
