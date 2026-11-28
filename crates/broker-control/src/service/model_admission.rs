use crate::{
    BrokerAccessVerifier, ModelAdmission, ModelAdmissionError as Error, ModelAdmissionLimits,
    ModelKind, PostgresControlStore, PostgresLocalBearerVerifier, PostgresResourceGrants,
    UpstreamBearerVerifier,
    local_bearer_verifier::bearer_kind,
    model_admission::{ModelIdentity, admit, authenticate_nonlocal},
};
use std::time::Instant;

/// Admits embeddings or rerank requests against fresh grants.
pub struct PostgresModelAdmissions<'a> {
    kind: ModelKind,
    native: &'a BrokerAccessVerifier,
    upstream: Option<&'a UpstreamBearerVerifier>,
    local: PostgresLocalBearerVerifier<'a>,
    grants: PostgresResourceGrants<'a>,
    scopes: &'a [String],
}
impl PostgresControlStore {
    pub fn model_admissions<'a>(
        &'a self,
        kind: ModelKind,
        native: &'a BrokerAccessVerifier,
        upstream: Option<&'a UpstreamBearerVerifier>,
        local_audience: &'a str,
        required_scopes: &'a [String],
        limits: ModelAdmissionLimits,
    ) -> Result<PostgresModelAdmissions<'a>, Error> {
        limits.validate(local_audience, required_scopes)?;
        Ok(PostgresModelAdmissions {
            kind,
            native,
            upstream,
            local: self.local_bearer_verifier(local_audience, limits.identity_json_bytes)?,
            grants: self.resource_grants(limits.grants_json_bytes)?,
            scopes: required_scopes,
        })
    }
}
impl<'a> PostgresModelAdmissions<'a> {
    pub async fn authorize(
        &self,
        raw: Option<&str>,
        original: Instant,
    ) -> Result<ModelAdmission<'a>, Error> {
        let identity = match raw {
            Some(raw) if bearer_kind(raw).is_some() => {
                ModelIdentity::Local(self.local.verify(raw, self.scopes, original).await?)
            }
            other => {
                authenticate_nonlocal(self.native, self.upstream, other, self.scopes, original)
                    .await?
            }
        };
        // A fresh grants snapshot is read even when every result is already cached.
        let snapshot = self.grants.read(identity.deadline(original)).await;
        admit(self.kind, identity, snapshot, original)
    }
}
