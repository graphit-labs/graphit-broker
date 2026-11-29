//! Token introspection (RFC 7662) for a client holding a live access token.
use crate::{
    Control, NativeClaims,
    error::Error,
    flow::now,
    oidc::{ACCESS, AccessRow, oauth},
};
use broker_security::{TokenKind, validate_local_auth_challenge};
use serde::Serialize;
use std::fmt;

#[derive(Serialize)]
pub struct OidcIntrospection {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
}
impl OidcIntrospection {
    fn inactive() -> Self {
        Self {
            active: false,
            client_id: None,
            scope: None,
            exp: None,
        }
    }
    fn active(row: AccessRow) -> Self {
        Self {
            active: true,
            client_id: Some(row.client),
            scope: (!row.scopes.is_empty()).then(|| row.scopes.join(" ")),
            exp: Some(row.expires_at / 1_000_000),
        }
    }
}
impl fmt::Debug for OidcIntrospection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcIntrospection([REDACTED])")
    }
}
impl OidcIntrospection {
    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Control {
    /// The live stored access grant behind a Broker access JWT, matching every claim.
    pub(crate) async fn access_grant(
        &self,
        tx: &mut crate::db::Tx,
        access: &NativeClaims,
    ) -> Result<Option<AccessRow>, Error> {
        if validate_local_auth_challenge(&access.jti).is_err() {
            return Ok(None);
        }
        let policy = &self.oidc()?.authorization;
        let hash = self.digest(TokenKind::OidcStoredAccess, &access.jti)?;
        let Some(row) = tx.one(&ACCESS, &[hash.into()]).await? else {
            return Ok(None);
        };
        let row = AccessRow::decode(row, policy.limits.json_bytes)?;
        if !row.matches(access, &policy.api_audience, now()?)? || row.principal(self)?.is_none() {
            return Ok(None);
        }
        Ok(Some(row))
    }

    /// Introspects `token` for the client and subject `authority` (a live access token)
    /// belongs to. Another client's or subject's token, and a missing one, are inactive.
    pub async fn introspect_oidc(
        &self,
        authority: &str,
        token: Option<&str>,
    ) -> Result<OidcIntrospection, Error> {
        let verifier = self.native_verifier()?;
        let authority = verifier
            .verify_for_oidc_operation(authority)
            .map_err(|_| oauth("invalid_token"))?;
        // A target the authority may not see (another client or subject) is inactive.
        let target = token
            .filter(|v| !v.is_empty())
            .and_then(|raw| verifier.verify_for_oidc_operation(raw).ok())
            .filter(|target| {
                target.client_id == authority.client_id && target.subject == authority.subject
            });
        let mut tx = self.db().read(self.deadline()).await?;
        if self.access_grant(&mut tx, &authority).await?.is_none() {
            return Err(oauth("invalid_token"));
        }
        let row = match target {
            None => None,
            Some(target) => self.access_grant(&mut tx, &target).await?,
        };
        tx.commit().await?;
        Ok(row.map_or_else(OidcIntrospection::inactive, OidcIntrospection::active))
    }
}
