//! The token endpoint's authorization-code grant, and the token pair every grant issues.
use crate::{
    BrokerIdTokenInput, Control,
    db::{Row, Sql, Tx},
    error::Error,
    flow::now,
    oidc::{
        NewToken, clock, current_principal, malformed, nonempty, oauth, seconds, secret, signing,
        within,
    },
    oidc_authorization::CodeGrant,
    oidc_principal::OidcPrincipal,
};
use broker_security::{TokenKind, validate_local_auth_challenge};
use chrono::{DateTime, Utc};
use oxide_auth::{
    code_grant::{
        accesstoken::{AccessToken, Authorization, Input, Output, Request},
        extensions::Pkce,
    },
    primitives::{
        grant::{Extensions, Grant},
        issuer::{IssuedToken, TokenType},
    },
};
use std::{borrow::Cow, fmt, time::Duration};
use zeroize::Zeroizing;

/// Access and refresh token lifetimes.
pub struct OidcTokenExchangePolicy {
    pub(crate) access_micros: i64,
    pub(crate) refresh_micros: i64,
}
impl fmt::Debug for OidcTokenExchangePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcTokenExchangePolicy([REDACTED])")
    }
}
impl OidcTokenExchangePolicy {
    /// Access tokens live 1 minute to 1 hour; refresh grants at least as long, up to 90 days.
    pub fn new(access_ttl: Duration, refresh_ttl: Duration) -> Result<Self, Error> {
        let invalid = || Error::invalid("configuration", "invalid OIDC token lifetimes");
        if !(Duration::from_secs(60)..=Duration::from_secs(3600)).contains(&access_ttl)
            || refresh_ttl < access_ttl
            || refresh_ttl > Duration::from_secs(90 * 86400)
        {
            return Err(invalid());
        }
        Ok(Self {
            access_micros: i64::try_from(access_ttl.as_micros()).map_err(|_| invalid())?,
            refresh_micros: i64::try_from(refresh_ttl.as_micros()).map_err(|_| invalid())?,
        })
    }
}

/// Form parameters after scalar-duplicate and transport validation.
pub struct OidcTokenExchangeInput<'a> {
    pub grant_type: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub code: Option<&'a str>,
    pub redirect_uri: Option<&'a str>,
    pub code_verifier: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub authorization: Option<(&'a str, &'a [u8])>,
}
impl fmt::Debug for OidcTokenExchangeInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcTokenExchangeInput([REDACTED])")
    }
}
impl Request for OidcTokenExchangeInput<'_> {
    fn valid(&self) -> bool {
        true
    }
    fn code(&self) -> Option<Cow<'_, str>> {
        self.code.map(Cow::Borrowed)
    }
    fn authorization(&self) -> Authorization<'_> {
        match self.authorization {
            None => Authorization::None,
            Some((user, pass)) => {
                Authorization::UsernamePassword(Cow::Borrowed(user), Cow::Borrowed(pass))
            }
        }
    }
    fn client_id(&self) -> Option<Cow<'_, str>> {
        self.client_id.map(Cow::Borrowed)
    }
    fn redirect_uri(&self) -> Option<Cow<'_, str>> {
        self.redirect_uri.map(Cow::Borrowed)
    }
    fn grant_type(&self) -> Option<Cow<'_, str>> {
        self.grant_type.map(Cow::Borrowed)
    }
    fn extension(&self, key: &str) -> Option<Cow<'_, str>> {
        match key {
            "code_verifier" => self.code_verifier.map(Cow::Borrowed),
            "resource" => self.resource.map(Cow::Borrowed),
            _ => None,
        }
    }
}

/// Committed tokens; the transport borrows them briefly.
pub struct OidcTokenExchangeResult {
    pub(crate) access: Zeroizing<String>,
    pub(crate) id: Zeroizing<String>,
    pub(crate) refresh: Option<Zeroizing<String>>,
    pub(crate) scope: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
    /// The refresh grant's own expiry, which the response must not outlive.
    pub(crate) grant_expires_at: Option<i64>,
}
impl fmt::Debug for OidcTokenExchangeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcTokenExchangeResult([REDACTED])")
    }
}
impl OidcTokenExchangeResult {
    pub fn access_token(&self) -> &str {
        &self.access
    }
    pub fn id_token(&self) -> &str {
        &self.id
    }
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh.as_deref().map(String::as_str)
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
    /// Whole seconds the access token has left; `invalid_grant` once it or its grant ended.
    pub fn expires_in(&self) -> Result<u64, Error> {
        remaining_with_grant(
            self.issued_at,
            self.expires_at,
            self.grant_expires_at,
            now()?,
        )
    }
}
fn remaining_with_grant(
    issued_at: i64,
    expires_at: i64,
    grant_expires_at: Option<i64>,
    now: i64,
) -> Result<u64, Error> {
    if grant_expires_at.is_some_and(|expiry| expiry <= issued_at || now >= expiry) {
        return Err(oauth("invalid_grant"));
    }
    remaining_seconds(issued_at, expires_at, now)
}
/// Whole seconds left in `issued_at..expires_at`; a rewound clock never extends it.
pub(crate) fn remaining_seconds(issued_at: i64, expires_at: i64, now: i64) -> Result<u64, Error> {
    if issued_at <= 0 || expires_at <= issued_at || now < issued_at {
        return Err(clock());
    }
    if now >= expires_at {
        return Err(oauth("invalid_grant"));
    }
    let seconds = u64::try_from((expires_at - now) / 1_000_000).map_err(|_| clock())?;
    if seconds == 0 {
        return Err(oauth("invalid_grant"));
    }
    Ok(seconds)
}
pub(crate) fn utc(micros: i64) -> Result<DateTime<Utc>, Error> {
    DateTime::from_timestamp_micros(micros).ok_or_else(clock)
}
/// The summed length of form parameters stays within the configured parameter budget.
pub(crate) fn bounded<'a>(
    values: impl IntoIterator<Item = &'a str>,
    authorization: Option<(&str, &[u8])>,
    limit: usize,
) -> Result<(), Error> {
    let mut total = authorization.map_or(0, |(user, pass)| user.len() + pass.len());
    for value in values {
        total = total
            .checked_add(value.len())
            .ok_or_else(|| oauth("invalid_request"))?;
    }
    if total > limit {
        return Err(oauth("invalid_request"));
    }
    Ok(())
}

/// What a token pair is signed for.
pub(crate) struct Issue<'a> {
    pub(crate) token: NewToken<'a>,
    pub(crate) scopes: &'a [String],
    pub(crate) amr: &'a [String],
    pub(crate) nonce: Option<&'a str>,
    pub(crate) code: Option<&'a str>,
    /// When set, a new refresh token in `token.family` that expires then.
    pub(crate) refresh_until: Option<i64>,
}

static BY_CODE: Sql = Sql::new(
    "SELECT request_hash,identity_subject,request_json,expires_at,created_at \
     FROM oidc_auth_requests WHERE code_hash=$1",
);
static BY_CODE_LOCKED: Sql = Sql::new(
    "SELECT request_hash,identity_subject,request_json,expires_at,created_at \
     FROM oidc_auth_requests WHERE code_hash=$1 FOR UPDATE",
);
static CONSUME_CODE: Sql = Sql::new(
    "DELETE FROM oidc_auth_requests WHERE request_hash=$1 AND code_hash=$2 AND expires_at>$3",
);

#[derive(PartialEq, Eq)]
struct CodeRow {
    hash: String,
    identity: String,
    json: String,
    expires_at: i64,
    created_at: i64,
}
impl CodeRow {
    fn decode(mut row: Row) -> Result<Self, Error> {
        Ok(Self {
            hash: row.take_text(0)?,
            identity: row.take_text(1)?,
            json: row.take_text(2)?,
            expires_at: row.int(3)?,
            created_at: row.int(4)?,
        })
    }
}

impl Control {
    /// Exchanges an authorization code (RFC 6749 §4.1.3) with its PKCE verifier for an
    /// access token, an ID token and, with `offline_access`, a refresh token. Every check,
    /// including PKCE, precedes consuming the code; a code is consumed once.
    pub async fn exchange_oidc_code(
        &self,
        input: OidcTokenExchangeInput<'_>,
    ) -> Result<OidcTokenExchangeResult, Error> {
        let oidc = self.oidc()?;
        let policy = &oidc.authorization;
        match input.grant_type {
            Some("authorization_code") => {}
            None => return Err(oauth("invalid_request")),
            _ => return Err(oauth("unsupported_grant_type")),
        }
        bounded(
            [
                input.grant_type,
                input.client_id,
                input.code,
                input.redirect_uri,
                input.code_verifier,
                input.resource,
            ]
            .into_iter()
            .flatten(),
            input.authorization,
            policy.limits.parameter_bytes(),
        )?;
        let raw = input.code.ok_or_else(|| oauth("invalid_request"))?;
        validate_local_auth_challenge(raw).map_err(|_| oauth("invalid_grant"))?;
        let verifier = input.code_verifier.ok_or_else(|| oauth("invalid_grant"))?;
        if !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"-._~".contains(&v))
        {
            return Err(oauth("invalid_grant"));
        }
        let hash = self.digest(TokenKind::OidcAuthorizationCode, raw)?;
        let mut sdk = AccessToken::new(&input);
        let client_id = match sdk.advance(Input::None) {
            Output::Authenticate {
                client,
                passdata: None,
            } => client.to_owned(),
            Output::Authenticate { .. } => return Err(oauth("invalid_client")),
            _ => return Err(oauth("invalid_request")),
        };
        if client_id != policy.cli_client_id && input.resource.is_none() {
            return Err(oauth("invalid_target"));
        }
        let cap = policy.limits.json_bytes;
        let key = [hash.clone().into()];
        let mut tx = self.db().write(self.deadline()).await?;
        let initial = CodeRow::decode(
            tx.one(&BY_CODE, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
        )?;
        let now_at = now()?;
        if initial.expires_at <= now_at {
            return Err(oauth("invalid_grant"));
        }
        within(&initial.json, cap)?;
        let grant =
            CodeGrant::parse(&initial.json, initial.created_at, now_at).ok_or_else(malformed)?;
        let fields = grant.request();
        if initial.identity != grant.principal.subject()
            || initial.created_at <= 0
            || initial.created_at > now_at
            || initial.expires_at.checked_sub(initial.created_at) != Some(policy.ttl_micros)
            || grant.oidc_subject != self.oidc_subject(&grant.principal)?
        {
            return Err(malformed());
        }
        if fields.client_id != client_id || input.redirect_uri != Some(fields.redirect_uri.as_str())
        {
            return Err(oauth("invalid_grant"));
        }
        if let Some(resource) = input.resource.map(str::trim).filter(|r| !r.is_empty())
            && fields.resource.as_deref() != Some(resource)
        {
            return Err(oauth("invalid_target"));
        }
        // The user before the code: the order every writer of a user's tokens follows.
        let principal = self.current(&mut tx, &grant.principal, cap).await?;
        let client = self.oidc_client(&mut tx, &client_id).await?;
        let current = CodeRow::decode(
            tx.one(&BY_CODE_LOCKED, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
        )?;
        if current != initial {
            return Err(oauth("invalid_grant"));
        }
        policy.revalidate_authorized(&fields, &client, self.deadline())?;
        match sdk.advance(Input::Authenticated) {
            Output::Recover { code } if code == raw => {}
            _ => return Err(oauth("invalid_request")),
        }
        let pkce = Pkce::required();
        let challenge = pkce
            .challenge(
                Some(Cow::Borrowed(&fields.code_challenge_method)),
                Some(Cow::Borrowed(&fields.code_challenge)),
            )
            .map_err(|_| malformed())?
            .ok_or_else(malformed)?;
        let mut extensions = Extensions::new();
        extensions.set(&pkce, challenge);
        let sdk_grant = Grant {
            owner_id: grant.oidc_subject.clone(),
            client_id: client_id.clone(),
            redirect_uri: fields.redirect_uri.parse().map_err(|_| malformed())?,
            scope: fields.scopes.join(" ").parse().map_err(|_| malformed())?,
            until: utc(current.expires_at)?,
            extensions,
        };
        match sdk.advance(Input::Recovered(Some(Box::new(sdk_grant)))) {
            Output::Extend { extensions } => pkce
                .verify(extensions.remove(&pkce), Some(Cow::Borrowed(verifier)))
                .map_err(|_| oauth("invalid_grant"))?,
            _ => return Err(oauth("invalid_grant")),
        }
        if !matches!(
            sdk.advance(Input::Extended {
                access_extensions: Extensions::new()
            }),
            Output::Issue { .. }
        ) {
            return Err(oauth("invalid_grant"));
        }
        let issued_at = now()?;
        let offline = fields.scopes.iter().any(|s| s == "offline_access");
        let family = if offline {
            secret()?.to_string()
        } else {
            String::new()
        };
        let principal_json = serde_json::to_string(&principal).map_err(|_| malformed())?;
        let scopes_json = serde_json::to_string(&fields.scopes).map_err(|_| malformed())?;
        let result = self
            .issue(
                &mut tx,
                Issue {
                    token: NewToken {
                        principal: &principal,
                        oidc_subject: &grant.oidc_subject,
                        client_id: &fields.client_id,
                        audience: &fields.api_audience,
                        resource: fields.resource.as_deref(),
                        principal_json: &principal_json,
                        scopes_json: &scopes_json,
                        family: &family,
                        auth_time: grant.auth_time,
                        created_at: issued_at,
                    },
                    scopes: &fields.scopes,
                    amr: &grant.amr,
                    nonce: nonempty(&fields.nonce),
                    code: Some(raw),
                    refresh_until: offline
                        .then(|| issued_at.checked_add(oidc.tokens.refresh_micros))
                        .map(|expiry| expiry.ok_or_else(clock))
                        .transpose()?,
                },
                None,
            )
            .await?;
        let issued = IssuedToken {
            token: result.access.to_string(),
            refresh: result.refresh.as_ref().map(|s| s.to_string()),
            until: utc(result.expires_at)?,
            token_type: TokenType::Bearer,
        };
        if !matches!(sdk.advance(Input::Issued(issued)), Output::Ok(_)) {
            return Err(Error::internal("signing", "the token response was refused"));
        }
        let consumed = tx
            .exec(
                &CONSUME_CODE,
                &[current.hash.into(), hash.into(), now()?.into()],
            )
            .await?;
        if consumed != 1 {
            return Err(oauth("invalid_grant"));
        }
        tx.commit().await?;
        result.expires_in()?;
        Ok(result)
    }

    /// The current profile behind a stored principal: re-read for a local user (locking its
    /// row), or the federated profile while its issuer is still trusted.
    pub(crate) async fn current(
        &self,
        tx: &mut Tx,
        stored: &OidcPrincipal,
        cap: i64,
    ) -> Result<OidcPrincipal, Error> {
        if let Some(local) = stored.as_local() {
            return current_principal(
                tx,
                &local.subject,
                &local.username,
                local.local_user_revision,
                cap,
                true,
            )
            .await?
            .ok_or_else(|| oauth("invalid_grant"));
        }
        if !stored.current_trust(self.upstream().map(|u| &**u)) {
            return Err(oauth("invalid_grant"));
        }
        Ok(stored.clone())
    }

    /// Signs an access and an ID token, stores the access token and, when asked, a new
    /// refresh token. `grant_expires_at` bounds the response by its refresh grant.
    pub(crate) async fn issue(
        &self,
        tx: &mut Tx,
        issue: Issue<'_>,
        grant_expires_at: Option<i64>,
    ) -> Result<OidcTokenExchangeResult, Error> {
        let oidc = self.oidc()?;
        let cap = oidc.authorization.limits.json_bytes;
        let token = &issue.token;
        within(token.principal_json, cap)?;
        within(token.scopes_json, cap)?;
        let issued_at = token.created_at;
        let expires_at = issued_at
            .checked_add(oidc.tokens.access_micros)
            .ok_or_else(clock)?
            / 1_000_000
            * 1_000_000;
        let jti = secret()?;
        let scope = issue.scopes.join(" ");
        let access = self.sign_access(token, &scope, &jti, expires_at)?;
        let p = token.principal;
        let id = oidc
            .issuer
            .sign_id(
                BrokerIdTokenInput {
                    subject: token.oidc_subject,
                    client_id: token.client_id,
                    resource: token.resource,
                    issued_at: seconds(issued_at)?,
                    expires_at: seconds(expires_at)?,
                    auth_time: seconds(token.auth_time)?,
                    amr: issue.amr,
                    nonce: issue.nonce,
                    access_token: &access,
                    code: issue.code,
                    preferred_username: Some(p.username()),
                    name: nonempty(p.name()),
                    email: nonempty(p.email()),
                    organization: nonempty(p.organization().trim()),
                    groups: p.teams(),
                    roles: p.roles(),
                },
                self.deadline(),
            )
            .map_err(signing)?;
        token
            .insert(
                tx,
                self.digest(TokenKind::OidcStoredAccess, &jti)?,
                &jti,
                "oidc_access",
                expires_at,
            )
            .await?;
        let refresh = match issue.refresh_until {
            Some(until) => {
                let refresh = Zeroizing::new(format!("gb_rt_{}", secret()?.as_str()));
                token
                    .insert(
                        tx,
                        self.digest(TokenKind::LocalRefresh, &refresh)?,
                        &secret()?,
                        "refresh",
                        until,
                    )
                    .await?;
                Some(refresh)
            }
            None => None,
        };
        Ok(OidcTokenExchangeResult {
            access,
            id: Zeroizing::new(id),
            refresh,
            scope,
            issued_at,
            expires_at,
            grant_expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_refresh_grant_cutoff_bounds_the_response() {
        let issued = 1_000_000_000;
        let access = issued + 600_000_000;
        let refresh = issued + 2_000_000;
        assert_eq!(
            remaining_with_grant(issued, access, Some(refresh), issued).unwrap(),
            600
        );
        assert_eq!(
            remaining_with_grant(issued, access, Some(refresh), refresh)
                .unwrap_err()
                .code,
            "invalid_grant"
        );
        assert_eq!(
            remaining_with_grant(issued, access, None, refresh).unwrap(),
            598
        );
    }
    #[test]
    fn remaining_lifetime_denies_a_clock_rewind_instead_of_extending_it() {
        let issued = 1_000_000_000;
        let expires = issued + 600_000_000;
        assert_eq!(remaining_seconds(issued, expires, issued).unwrap(), 600);
        assert_eq!(
            remaining_seconds(issued, expires, issued + 1_000_000).unwrap(),
            599
        );
        for (now, code) in [
            (issued - 1, "clock"),
            (i64::MIN, "clock"),
            (expires, "invalid_grant"),
            (expires - 1, "invalid_grant"),
        ] {
            assert_eq!(
                remaining_seconds(issued, expires, now).unwrap_err().code,
                code
            );
        }
        assert_eq!(
            remaining_seconds(issued, issued, issued).unwrap_err().code,
            "clock"
        );
    }
}
