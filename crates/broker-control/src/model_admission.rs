//! Admission of embeddings and rerank requests against the current grants.
use crate::{
    Accept, Capability, Control, Principal, error::Error, resource_policy::inference_cache_scope,
};
use std::time::{Instant, SystemTime};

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

/// An admitted model request: its deadline, the caller's credential expiry and their
/// cache partition.
pub struct ModelAdmission {
    original: Instant,
    expires_at: Option<SystemTime>,
    cache_scope: [u8; 32],
}
broker_security::redacted!(ModelAdmission);
impl ModelAdmission {
    /// Fails once the request deadline passes or the caller's credential expires.
    pub fn check(&self) -> Result<(), Error> {
        // Credential expiry is checked first so it stays the reported cause once both elapse.
        if self
            .expires_at
            .is_some_and(|expiry| SystemTime::now() >= expiry)
        {
            return Err(Error::unauthorized());
        }
        if Instant::now() >= self.original {
            return Err(Error::deadline());
        }
        Ok(())
    }
    /// The request deadline, or earlier when the caller's credential expires first.
    pub fn deadline(&self) -> Instant {
        let Some(expiry) = self.expires_at else {
            return self.original;
        };
        let left = expiry.duration_since(SystemTime::now()).unwrap_or_default();
        self.original.min(Instant::now() + left)
    }
    /// An opaque per-caller cache partition.
    pub fn cache_scope(&self) -> [u8; 32] {
        self.cache_scope
    }
}

impl Control {
    /// Authenticates `bearer` (none is an anonymous caller) and checks the model grant.
    /// Local bearers must be issued for `local_audience`; every credential must carry
    /// `scopes`. The admission lasts until `original`.
    pub async fn admit_model(
        &self,
        kind: ModelKind,
        bearer: Option<&str>,
        local_audience: &str,
        scopes: &[String],
        original: Instant,
    ) -> Result<ModelAdmission, Error> {
        let principal = match bearer {
            None => None,
            Some(bearer) => Some(
                self.authenticate(
                    bearer,
                    &Accept {
                        native: true,
                        local: Some(local_audience.to_owned()),
                        upstream: true,
                        scopes: scopes.to_vec(),
                        indexing_job: true,
                    },
                )
                .await?,
            ),
        };
        let policy = self.policy().await?;
        let who = principal.as_ref().map(Principal::who);
        if !crate::control::allows(
            &policy,
            principal.as_ref(),
            None,
            &Capability::Inference(kind),
        )? {
            return Err(Error::denied());
        }
        Ok(ModelAdmission {
            original,
            expires_at: principal.as_ref().map(Principal::expires_at),
            cache_scope: inference_cache_scope(who),
        })
    }
}
