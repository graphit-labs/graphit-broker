use super::{OidcAuthorizationRequestInfo, PendingFields};
use crate::oidc_principal::OidcPrincipal;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// A committed authorization code, not an access token or a PROJECT permission.
pub struct OidcAuthorizationCode {
    pub(crate) code: Zeroizing<String>,
    pub(crate) info: OidcAuthorizationRequestInfo,
    pub(crate) oidc_subject: String,
    pub(crate) amr: Vec<String>,
    pub(crate) auth_time: i64,
}
impl fmt::Debug for OidcAuthorizationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcAuthorizationCode([REDACTED])")
    }
}
impl OidcAuthorizationCode {
    pub fn code(&self) -> &str {
        &self.code
    }
    pub const fn info(&self) -> &OidcAuthorizationRequestInfo {
        &self.info
    }
    pub fn oidc_subject(&self) -> &str {
        &self.oidc_subject
    }
    pub fn amr(&self) -> &[String] {
        &self.amr
    }
    /// Microseconds since the Unix epoch.
    pub const fn auth_time(&self) -> i64 {
        self.auth_time
    }
}

/// The stored JSON of an authorized request: its pending fields in phase `authorized`, the
/// signed-in principal, its pairwise subject and how and when it signed in.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeGrant {
    format: String,
    phase: String,
    client_id: String,
    api_audience: String,
    #[serde(deserialize_with = "required")]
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
fn required<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
impl CodeGrant {
    pub(crate) fn new(
        request: PendingFields,
        principal: OidcPrincipal,
        oidc_subject: String,
        amr: Vec<String>,
        auth_time: i64,
    ) -> Self {
        Self {
            format: request.format,
            phase: "authorized".into(),
            client_id: request.client_id,
            api_audience: request.api_audience,
            resource: request.resource,
            redirect_uri: request.redirect_uri,
            state: request.state,
            scopes: request.scopes,
            response_mode: request.response_mode,
            nonce: request.nonce,
            code_challenge: request.code_challenge,
            code_challenge_method: request.code_challenge_method,
            principal,
            oidc_subject,
            amr,
            auth_time,
        }
    }
    /// The authorized request's own fields.
    pub(crate) fn request(&self) -> PendingFields {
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
    /// A stored grant: one exact object, a valid principal and a plausible login time.
    pub(crate) fn parse(raw: &str, created_at: i64, now: i64) -> Option<Self> {
        let grant: Self = broker_now_wire::parse_object(raw).ok()?;
        let valid = grant.format == "rust-broker-authorization-v1"
            && grant.phase == "authorized"
            && grant.principal.valid()
            && grant.principal.initial_amr(&grant.amr)
            && grant.auth_time >= created_at
            && grant.auth_time > 0
            && grant.auth_time <= now;
        valid.then_some(grant)
    }
}
