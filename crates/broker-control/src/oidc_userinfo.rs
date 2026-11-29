//! The UserInfo endpoint: the current profile behind a live access token.
use crate::{
    Control,
    error::Error,
    oidc::{current_principal, oauth},
};
use serde::Serialize;
use std::fmt;

#[derive(Serialize)]
pub struct OidcUserInfo {
    pub(crate) sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) organization: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) groups: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) roles: Vec<String>,
}
impl fmt::Debug for OidcUserInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcUserInfo([REDACTED])")
    }
}

impl Control {
    /// The profile of the user `raw` (a Broker access JWT with a live stored grant) names:
    /// a local user's current profile, or the federated profile while its issuer is trusted.
    pub async fn oidc_userinfo(&self, raw: &str) -> Result<OidcUserInfo, Error> {
        let access = self
            .native_verifier()?
            .verify_for_oidc_operation(raw)
            .map_err(|_| oauth("invalid_token"))?;
        let cap = self.oidc()?.authorization.limits.json_bytes;
        let mut tx = self.db().read(self.deadline()).await?;
        let row = self
            .access_grant(&mut tx, &access)
            .await?
            .ok_or_else(|| oauth("invalid_token"))?;
        let stored = row.principal(self)?.ok_or_else(|| oauth("invalid_token"))?;
        let principal = match stored.as_local() {
            Some(local) => current_principal(
                &mut tx,
                &local.subject,
                &local.username,
                local.local_user_revision,
                cap,
                false,
            )
            .await?
            .ok_or_else(|| oauth("invalid_token"))?,
            None if stored.current_trust(self.upstream().map(|u| &**u)) => stored,
            None => return Err(oauth("invalid_token")),
        };
        tx.commit().await?;
        let optional = |value: &str| (!value.is_empty()).then(|| value.to_owned());
        Ok(OidcUserInfo {
            sub: row.oidc_subject,
            preferred_username: optional(principal.username()),
            name: optional(principal.name()),
            email: optional(principal.email()),
            organization: optional(principal.organization()),
            groups: principal.teams().to_vec(),
            roles: principal.roles().to_vec(),
        })
    }
}
