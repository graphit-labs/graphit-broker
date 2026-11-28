use crate::service::oidc_principal::OidcPrincipal;
use crate::{OidcTokenExchangeError as Error, oidc_authorization::PendingFields};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizedFields {
    format: String,
    phase: String,
    client_id: String,
    api_audience: String,
    #[serde(deserialize_with = "resource")]
    resource: Option<String>,
    redirect_uri: String,
    state: String,
    scopes: Vec<String>,
    response_mode: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(deserialize_with = "broker_now_wire::object")]
    pub(crate) principal: OidcPrincipal,
    pub(crate) oidc_subject: String,
    pub(crate) amr: Vec<String>,
    pub(crate) auth_time: i64,
}
impl AuthorizedFields {
    pub(crate) fn request_fields(&self) -> PendingFields {
        PendingFields {
            format: self.format.clone(),
            phase: self.phase.clone(),
            client_id: self.client_id.clone(),
            api_audience: self.api_audience.clone(),
            resource: self.resource.clone(),
            redirect_uri: self.redirect_uri.clone(),
            state: self.state.clone(),
            scopes: self.scopes.clone(),
            response_mode: self.response_mode.clone(),
            nonce: self.nonce.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
        }
    }
    pub(crate) fn validate(&self, created_at: i64, now: i64) -> Result<(), Error> {
        if self.format != "rust-broker-authorization-v1"
            || self.phase != "authorized"
            || !self.principal.valid()
            || !self.principal.initial_amr(&self.amr)
            || self.auth_time < created_at
            || self.auth_time <= 0
            || self.auth_time > now
        {
            return Err(Error::MalformedStored);
        }
        Ok(())
    }
}
fn resource<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
pub(crate) fn parse(raw: &str) -> Result<AuthorizedFields, Error> {
    broker_now_wire::parse_object(raw).map_err(|_| Error::MalformedStored)
}
