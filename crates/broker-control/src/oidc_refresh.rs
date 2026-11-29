//! The token endpoint's refresh grant: rotation within a family, and reuse detection.
use crate::{
    Control,
    db::{Row, Sql},
    error::Error,
    flow::now,
    oidc::{NewToken, malformed, oauth, revoke_all, within},
    oidc_principal::OidcPrincipal,
    oidc_token_exchange::{Issue, OidcTokenExchangeResult, bounded, utc},
};
use broker_security::{TokenKind, validate_local_auth_challenge};
use oxide_auth::{
    code_grant::refresh::{Input, Output, Refresh, Request},
    primitives::{
        grant::{Extensions, Grant},
        issuer::{RefreshedToken, TokenType},
        scope::Scope,
    },
};
use std::{borrow::Cow, fmt};

pub struct OidcRefreshInput<'a> {
    pub grant_type: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub refresh_token: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub authorization: Option<(&'a str, &'a [u8])>,
}
impl fmt::Debug for OidcRefreshInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcRefreshInput([REDACTED])")
    }
}
impl Request for OidcRefreshInput<'_> {
    fn valid(&self) -> bool {
        true
    }
    fn refresh_token(&self) -> Option<Cow<'_, str>> {
        self.refresh_token.map(Cow::Borrowed)
    }
    fn scope(&self) -> Option<Cow<'_, str>> {
        self.scope.map(Cow::Borrowed)
    }
    fn grant_type(&self) -> Option<Cow<'_, str>> {
        self.grant_type.map(Cow::Borrowed)
    }
    fn authorization(&self) -> Option<(Cow<'_, str>, Cow<'_, [u8]>)> {
        self.authorization
            .map(|(u, p)| (Cow::Borrowed(u), Cow::Borrowed(p)))
    }
    fn extension(&self, key: &str) -> Option<Cow<'_, str>> {
        match key {
            "client_id" => self.client_id.map(Cow::Borrowed),
            "resource" => self.resource.map(Cow::Borrowed),
            _ => None,
        }
    }
}
/// The requested scopes, a subset of the grant; a missing `scope` keeps the grant's.
pub(crate) fn requested_scopes(
    raw: Option<&str>,
    granted: &[String],
) -> Result<Vec<String>, Error> {
    let Some(raw) = raw else {
        return Ok(granted.to_vec());
    };
    // The protocol distinguishes a missing scope from a present empty element.
    raw.parse::<Scope>().map_err(|_| oauth("invalid_scope"))?;
    let mut result: Vec<String> = Vec::new();
    for token in raw.split(' ') {
        if token.is_empty() || !granted.iter().any(|v| v == token) {
            return Err(oauth("invalid_scope"));
        }
        if !result.iter().any(|v| v == token) {
            result.push(token.to_owned());
        }
    }
    Ok(result)
}

static REFRESH: Sql = Sql::new(
    "SELECT token_id,subject,oidc_subject,client_id,audience,resource,principal_json,scopes_json,\
     local_user_revision,family_id,auth_time,expires_at,created_at,consumed_at,revoked_at,\
     last_used_at FROM local_tokens WHERE token_hash=$1 AND token_kind='refresh'",
);
static REFRESH_LOCKED: Sql = Sql::new(
    "SELECT token_id,subject,oidc_subject,client_id,audience,resource,principal_json,scopes_json,\
     local_user_revision,family_id,auth_time,expires_at,created_at,consumed_at,revoked_at,\
     last_used_at FROM local_tokens WHERE token_hash=$1 AND token_kind='refresh' FOR UPDATE",
);
static CONSUME: Sql = Sql::new(
    "UPDATE local_tokens SET consumed_at=$1,last_used_at=$1 WHERE token_hash=$2 \
     AND token_kind='refresh' AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>$1",
);
pub(crate) static REVOKE_FAMILY: Sql =
    Sql::new("UPDATE local_tokens SET revoked_at=$1 WHERE family_id=$2 AND revoked_at IS NULL");

/// A refresh token row; `consumed` and `revoked` are its state.
#[derive(PartialEq, Eq)]
struct Stored {
    token_id: String,
    subject: String,
    oidc_subject: String,
    client_id: String,
    audience: String,
    resource: String,
    principal_json: String,
    scopes: Vec<String>,
    revision: i64,
    family: String,
    auth_time: i64,
    expires_at: i64,
    created_at: i64,
}
struct State {
    consumed: bool,
    revoked: bool,
}
fn decode(mut row: Row, cap: i64) -> Result<(Stored, State), Error> {
    within(row.text(6)?, cap)?;
    within(row.text(7)?, cap)?;
    let stored = Stored {
        scopes: parse_refresh_scopes(row.text(7)?)?,
        token_id: row.take_text(0)?,
        subject: row.take_text(1)?,
        oidc_subject: row.take_text(2)?,
        client_id: row.take_text(3)?,
        audience: row.take_text(4)?,
        resource: row.take_text(5)?,
        principal_json: row.take_text(6)?,
        revision: row.int(8)?,
        family: row.take_text(9)?,
        auth_time: row.int(10)?,
        expires_at: row.int(11)?,
        created_at: row.int(12)?,
    };
    let now = now()?;
    for id in [&stored.token_id, &stored.oidc_subject, &stored.family] {
        validate_local_auth_challenge(id).map_err(|_| malformed())?;
    }
    let (consumed, revoked, used) = (row.opt_int(13)?, row.opt_int(14)?, row.opt_int(15)?);
    if stored.created_at <= 0
        || stored.created_at > now
        || stored.expires_at <= stored.created_at
        || stored.auth_time <= 0
        || stored.auth_time > stored.created_at
        || stored.revision < 0
        || crate::oidc_authorization::OidcClientId::parse(&stored.client_id).is_none()
        || !crate::identity::safe_identity_segment(&stored.audience, 128)
        || (!stored.resource.is_empty() && stored.resource.trim() != stored.resource)
        || [consumed, revoked, used]
            .iter()
            .any(|v| v.is_some_and(|v| v < stored.created_at || v > now))
    {
        return Err(malformed());
    }
    Ok((
        stored,
        State {
            consumed: consumed.is_some(),
            revoked: revoked.is_some(),
        },
    ))
}
/// Stored refresh scopes: a non-empty set of the OpenID scopes the Broker grants.
fn parse_refresh_scopes(raw: &str) -> Result<Vec<String>, Error> {
    let scopes: Vec<String> = serde_json::from_str(raw).map_err(|_| malformed())?;
    let valid = !scopes.is_empty()
        && scopes.iter().enumerate().all(|(i, s)| {
            matches!(
                s.as_str(),
                "openid" | "profile" | "email" | "phone" | "address" | "offline_access"
            ) && !scopes[..i].contains(s)
        });
    if !valid {
        return Err(malformed());
    }
    Ok(scopes)
}

impl Control {
    /// Rotates a refresh token (RFC 6749 §6): consumes it and issues a new access, ID and
    /// refresh token in the same family, optionally with narrower scopes. Presenting a
    /// consumed refresh token revokes its whole family.
    pub async fn refresh_oidc(
        &self,
        input: OidcRefreshInput<'_>,
    ) -> Result<OidcTokenExchangeResult, Error> {
        let policy = &self.oidc()?.authorization;
        match input.grant_type {
            Some("refresh_token") => {}
            None => return Err(oauth("invalid_request")),
            _ => return Err(oauth("unsupported_grant_type")),
        }
        bounded(
            [
                input.grant_type,
                input.client_id,
                input.refresh_token,
                input.scope,
                input.resource,
            ]
            .into_iter()
            .flatten(),
            input.authorization,
            policy.limits.parameter_bytes(),
        )?;
        let raw = input
            .refresh_token
            .filter(|v| !v.is_empty())
            .ok_or_else(|| oauth("invalid_request"))?;
        let suffix = raw
            .strip_prefix("gb_rt_")
            .ok_or_else(|| oauth("invalid_grant"))?;
        validate_local_auth_challenge(suffix).map_err(|_| oauth("invalid_grant"))?;
        let client_id = input
            .client_id
            .filter(|v| !v.is_empty())
            .ok_or_else(|| oauth("invalid_request"))?;
        let mut sdk = Refresh::new(&input);
        match sdk.advance(Input::None) {
            Output::RecoverRefresh { token } if token == raw => {}
            Output::Unauthenticated { .. } => return Err(oauth("invalid_client")),
            _ => return Err(oauth("invalid_request")),
        }
        if client_id != policy.cli_client_id && input.resource.is_none() {
            return Err(oauth("invalid_target"));
        }
        let hash = self.digest(TokenKind::LocalRefresh, raw)?;
        let key = [hash.clone().into()];
        let cap = policy.limits.json_bytes;
        let mut tx = self.db().write(self.deadline()).await?;
        let (initial, _) = decode(
            tx.one(&REFRESH, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
            cap,
        )?;
        let observed = OidcPrincipal::parse(&initial.principal_json)?;
        if initial.client_id != client_id {
            return Err(oauth("invalid_grant"));
        }
        if initial.subject != observed.subject()
            || initial.revision != observed.revision()
            || initial.audience != policy.api_audience
            || initial.oidc_subject != self.oidc_subject(&observed)?
        {
            return Err(malformed());
        }
        // The user before the token: the order every writer of a user's tokens follows.
        // Concurrent refreshes of one token then serialise on the token row.
        let principal = self.current(&mut tx, &observed, cap).await?;
        let client = self.oidc_client(&mut tx, client_id).await?;
        let (stored, state) = decode(
            tx.one(&REFRESH_LOCKED, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
            cap,
        )?;
        if stored != initial {
            return Err(oauth("invalid_grant"));
        }
        let resource = (!stored.resource.is_empty()).then_some(stored.resource.as_str());
        if !policy.refresh_resource_allowed(resource)
            || (client_id != policy.cli_client_id && resource.is_none())
        {
            return Err(oauth("invalid_target"));
        }
        if let Some(requested) = input.resource.map(str::trim).filter(|r| !r.is_empty())
            && resource != Some(requested)
        {
            return Err(oauth("invalid_target"));
        }
        let scopes = requested_scopes(input.scope, &stored.scopes)?;
        if state.revoked {
            return Err(oauth("invalid_grant"));
        }
        if state.consumed {
            // Reuse of a rotated token: the family may be stolen, so none of it stays live.
            revoke_all(
                &mut tx,
                &REVOKE_FAMILY,
                &[now()?.into(), stored.family.as_str().into()],
            )
            .await?;
            tx.commit().await?;
            return Err(oauth("invalid_grant"));
        }
        if stored.expires_at <= now()? {
            return Err(oauth("invalid_grant"));
        }
        let grant = Grant {
            owner_id: stored.oidc_subject.clone(),
            client_id: client_id.to_owned(),
            redirect_uri: client
                .redirects
                .first()
                .ok_or_else(malformed)?
                .parse()
                .map_err(|_| malformed())?,
            scope: stored.scopes.join(" ").parse().map_err(|_| malformed())?,
            until: utc(stored.expires_at)?,
            extensions: Extensions::new(),
        };
        match sdk.advance(Input::Recovered {
            scope: input.scope.map(Cow::Borrowed),
            grant: Some(Box::new(grant)),
        }) {
            Output::Unauthenticated { client, pass: None } if client == client_id => {}
            _ => return Err(oauth("invalid_grant")),
        }
        let narrowed: Scope = scopes
            .join(" ")
            .parse()
            .map_err(|_| oauth("invalid_scope"))?;
        match sdk.advance(Input::Authenticated {
            scope: input.scope.map(Cow::Borrowed),
        }) {
            Output::Refresh { token, grant } if token == raw && grant.scope == narrowed => {}
            _ => return Err(oauth("invalid_scope")),
        }
        let issued_at = now()?;
        if tx.exec(&CONSUME, &[issued_at.into(), hash.into()]).await? != 1 {
            return Err(Error::storage());
        }
        let principal_json = serde_json::to_string(&principal).map_err(|_| malformed())?;
        let scopes_json = serde_json::to_string(&scopes).map_err(|_| malformed())?;
        let amr = [principal.auth_method().to_owned()];
        let result = self
            .issue(
                &mut tx,
                Issue {
                    token: NewToken {
                        principal: &principal,
                        oidc_subject: &stored.oidc_subject,
                        client_id,
                        audience: &stored.audience,
                        resource,
                        principal_json: &principal_json,
                        scopes_json: &scopes_json,
                        family: &stored.family,
                        auth_time: stored.auth_time,
                        created_at: issued_at,
                    },
                    scopes: &scopes,
                    amr: &amr,
                    nonce: None,
                    code: None,
                    refresh_until: Some(stored.expires_at),
                },
                Some(stored.expires_at),
            )
            .await?;
        let refreshed = RefreshedToken {
            token: result.access.to_string(),
            refresh: result.refresh.as_ref().map(|s| s.to_string()),
            until: utc(result.expires_at)?,
            token_type: TokenType::Bearer,
        };
        if !matches!(sdk.advance(Input::Refreshed(refreshed)), Output::Ok(_)) {
            return Err(Error::internal("signing", "the token response was refused"));
        }
        tx.commit().await?;
        result.expires_in()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absence_empty_elements_and_narrowing_remain_distinct() {
        let grant = vec!["openid".into(), "offline_access".into()];
        assert_eq!(requested_scopes(None, &grant).unwrap(), grant);
        assert_eq!(
            requested_scopes(Some("openid openid"), &grant).unwrap(),
            ["openid"]
        );
        for raw in [
            "",
            " ",
            " openid",
            "openid ",
            "openid  offline_access",
            "openid\toffline_access",
            "email",
        ] {
            assert_eq!(
                requested_scopes(Some(raw), &grant).unwrap_err().code,
                "invalid_scope"
            );
        }
    }
}
