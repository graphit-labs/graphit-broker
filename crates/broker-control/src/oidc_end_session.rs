//! RP-initiated logout: a signed ID token hint revokes every stored token of its subject
//! and client. Access JWTs already issued stay valid until they expire.
use crate::{
    Control,
    db::Sql,
    error::Error,
    flow::now,
    oidc::{clock, malformed, oauth, revoke_all},
    oidc_principal::OidcPrincipal,
    oidc_revocation::LOCK_USER,
    oidc_token_exchange::bounded,
};
use std::fmt;

pub struct OidcEndSessionInput<'a> {
    pub id_token_hint: Option<&'a str>,
    pub client_id: Option<&'a str>,
}
impl fmt::Debug for OidcEndSessionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcEndSessionInput([REDACTED])")
    }
}

static NEWEST: Sql = Sql::new(
    "SELECT subject,principal_json,local_user_revision,created_at FROM local_tokens \
     WHERE oidc_subject=$1 AND client_id=$2 AND audience=$3 \
     AND token_kind IN ('oidc_access','refresh') ORDER BY created_at DESC LIMIT 1",
);
static REVOKE_PAIR: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE oidc_subject=$2 AND client_id=$3 \
     AND audience=$4 AND token_kind IN ('oidc_access','refresh') AND revoked_at IS NULL",
);

impl Control {
    /// Revokes the stored access and refresh tokens of the hint's subject and client.
    pub async fn end_oidc_session(&self, input: OidcEndSessionInput<'_>) -> Result<(), Error> {
        let policy = &self.oidc()?.authorization;
        bounded(
            [input.id_token_hint, input.client_id].into_iter().flatten(),
            None,
            policy.limits.parameter_bytes(),
        )?;
        let raw = input
            .id_token_hint
            .filter(|v| !v.is_empty())
            .ok_or_else(|| oauth("invalid_request"))?;
        let hint = self.native_verifier()?.verify_end_session_hint(raw)?;
        if input.client_id.is_some_and(|v| v != hint.client_id) {
            return Err(oauth("invalid_request"));
        }
        let audience = policy.api_audience.as_str();
        let pair = [
            hint.subject.as_str().into(),
            hint.client_id.as_str().into(),
            audience.into(),
        ];
        let mut tx = self.db().write(self.deadline()).await?;
        let mut newest = 0;
        if let Some(row) = tx.one(&NEWEST, &pair).await? {
            crate::oidc::within(row.text(1)?, policy.limits.json_bytes)?;
            let principal = OidcPrincipal::parse(row.text(1)?)?;
            newest = row.int(3)?;
            if newest <= 0
                || principal.subject() != row.text(0)?
                || principal.revision() != row.int(2)?
                || self.oidc_subject(&principal)? != hint.subject
            {
                return Err(malformed());
            }
            if principal.as_local().is_some() {
                // The user before its tokens, even when the user is already gone.
                tx.one(&LOCK_USER, &[principal.subject().into()]).await?;
            }
        }
        let now = now()?;
        if now < newest {
            return Err(clock());
        }
        let [subject, client, audience] = pair;
        revoke_all(
            &mut tx,
            &REVOKE_PAIR,
            &[now.into(), subject, client, audience],
        )
        .await?;
        tx.commit().await
    }
}
