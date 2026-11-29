//! Token revocation (RFC 7009): only possession of the raw token revokes it.
use crate::{
    Control,
    db::Sql,
    error::Error,
    flow::now,
    oidc::{malformed, oauth, revoke_all},
    oidc_authorization::OidcClientId,
    oidc_principal::OidcPrincipal,
    oidc_token_exchange::bounded,
};
use broker_security::{TokenKind, validate_local_auth_challenge};
use std::{fmt, time::UNIX_EPOCH};

pub struct OidcRevocationInput<'a> {
    pub token: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub token_type_hint: Option<&'a str>,
    pub authorization: Option<(&'a str, &'a [u8])>,
}
impl fmt::Debug for OidcRevocationInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcRevocationInput([REDACTED])")
    }
}

static REFRESH: Sql = Sql::new(
    "SELECT subject,oidc_subject,client_id,audience,family_id,principal_json,local_user_revision,\
     expires_at,created_at,revoked_at FROM local_tokens WHERE token_hash=$1 AND token_kind='refresh'",
);
static REFRESH_LOCKED: Sql = Sql::new(
    "SELECT subject,oidc_subject,client_id,audience,family_id,principal_json,local_user_revision,\
     expires_at,created_at,revoked_at FROM local_tokens WHERE token_hash=$1 \
     AND token_kind='refresh' FOR UPDATE",
);
pub(crate) static LOCK_USER: Sql =
    Sql::new("SELECT subject FROM local_users WHERE subject=$1 FOR UPDATE");
static REVOKE_FAMILY: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE family_id=$2 AND client_id=$3 AND audience=$4 \
     AND revoked_at IS NULL",
);
static REVOKE_ACCESS: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE token_hash=$2 AND token_kind='oidc_access' \
     AND token_id=$3 AND client_id=$4 AND oidc_subject=$5 AND expires_at=$6 AND audience=$7 \
     AND expires_at>$1 AND revoked_at IS NULL",
);

impl Control {
    /// Revokes a refresh token's whole family, or one access token. Unknown tokens, and
    /// tokens of another client, succeed without effect.
    pub async fn revoke_oidc(&self, input: OidcRevocationInput<'_>) -> Result<(), Error> {
        let policy = &self.oidc()?.authorization;
        if input.authorization.is_some() {
            return Err(oauth("invalid_client"));
        }
        bounded(
            [input.token, input.client_id, input.token_type_hint]
                .into_iter()
                .flatten(),
            None,
            policy.limits.parameter_bytes(),
        )?;
        let raw = input
            .token
            .filter(|v| !v.is_empty())
            .ok_or_else(|| oauth("invalid_request"))?;
        let client = input
            .client_id
            .filter(|v| !v.is_empty())
            .ok_or_else(|| oauth("invalid_request"))?;
        if OidcClientId::parse(client).is_none() {
            return Err(oauth("invalid_request"));
        }
        // A hint never changes how the token is recognised.
        let refresh_hash = raw
            .strip_prefix("gb_rt_")
            .filter(|suffix| validate_local_auth_challenge(suffix).is_ok())
            .map(|_| self.digest(TokenKind::LocalRefresh, raw))
            .transpose()?;
        let access = match refresh_hash {
            None => self
                .native_verifier()?
                .verify_for_oidc_operation(raw)
                .ok()
                .filter(|access| access.client_id == client),
            Some(_) => None,
        };
        let audience = policy.api_audience.as_str();
        let mut tx = self.db().write(self.deadline()).await?;
        self.oidc_client(&mut tx, client).await?;
        if let Some(hash) = refresh_hash {
            let key = [hash.into()];
            let Some(initial) = tx.one(&REFRESH, &key).await? else {
                return tx.commit().await;
            };
            if initial.text(2)? != client {
                return tx.commit().await;
            }
            let principal = OidcPrincipal::parse(initial.text(5)?)?;
            if principal.subject() != initial.text(0)?
                || principal.revision() != initial.int(6)?
                || self.oidc_subject(&principal)? != initial.text(1)?
                || validate_local_auth_challenge(initial.text(4)?).is_err()
            {
                return Err(malformed());
            }
            if principal.as_local().is_some() {
                // The user before the token, even when the user is already gone.
                tx.one(&LOCK_USER, &[principal.subject().into()]).await?;
            }
            if let Some(current) = tx.one(&REFRESH_LOCKED, &key).await? {
                let now = now()?;
                let created = current.int(8)?;
                if now < created {
                    return Err(crate::oidc::clock());
                }
                if current == initial
                    && current.text(3)? == audience
                    && current.int(7)? > now
                    && current.opt_int(9)?.is_none()
                {
                    let family = current.text(4)?;
                    let params = [now.into(), family.into(), client.into(), audience.into()];
                    if revoke_all(&mut tx, &REVOKE_FAMILY, &params).await? == 0 {
                        return Err(Error::storage());
                    }
                }
            }
        } else if let Some(access) = access
            && validate_local_auth_challenge(&access.jti).is_ok()
            && let Some(expiry) = access
                .expires_at
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|v| i64::try_from(v.as_secs()).ok())
                .and_then(|v| v.checked_mul(1_000_000))
        {
            let hash = self.digest(TokenKind::OidcStoredAccess, &access.jti)?;
            tx.exec(
                &REVOKE_ACCESS,
                &[
                    now()?.into(),
                    hash.into(),
                    access.jti.as_str().into(),
                    access.client_id.as_str().into(),
                    access.subject.as_str().into(),
                    expiry.into(),
                    audience.into(),
                ],
            )
            .await?;
        }
        tx.commit().await
    }
}
