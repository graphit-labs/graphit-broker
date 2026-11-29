//! The Broker's OpenID Provider: its settings on [`Control`] and the stored grants its flows
//! share.
//!
//! Pending authorization requests and their codes live in `oidc_auth_requests`; access and
//! refresh tokens in `local_tokens`. Every flow is one transaction written once for all
//! backends. Refresh tokens of one login share a `family_id`: a refresh consumes the
//! presented token and mints the next generation, and presenting a consumed token again
//! revokes the whole family.
use crate::{
    BrokerAccessIssueError, BrokerAccessIssuer, BrokerAccessTokenInput, BrokerAccessVerifier,
    Control, DeviceAuthorizationPolicy, OidcAuthorizationPolicy, OidcTokenExchangePolicy,
    db::{Row, Sql, Tx, Value},
    error::Error,
    identity::{safe_identity_segment, valid_identity_subject},
    oidc_principal::{LocalPrincipal, OidcPrincipal},
};
use broker_security::{TokenKind, new_local_auth_challenge};
use std::collections::HashSet;
use zeroize::Zeroizing;

/// The settings of the OpenID Provider endpoints.
pub struct Oidc {
    pub authorization: OidcAuthorizationPolicy,
    pub tokens: OidcTokenExchangePolicy,
    pub issuer: BrokerAccessIssuer,
    /// The device authorization grant, offered only when local sign-in is available.
    pub device: Option<DeviceAuthorizationPolicy>,
}
broker_security::redacted!(Oidc);

/// An OAuth error code (RFC 6749 §5.2, RFC 6750 §3.1, RFC 8628 §3.5): `invalid_client` and
/// `invalid_token` are unauthenticated, every other refusal is an invalid request.
pub fn oauth(code: &'static str) -> Error {
    let message = match code {
        "invalid_request" => "the request is missing or repeats a parameter, or is malformed",
        "invalid_client" => "client authentication failed",
        "invalid_grant" => "the grant is invalid, expired, revoked or was issued to another client",
        "invalid_target" => "the requested resource is not accepted",
        "invalid_scope" => "the requested scope is invalid or exceeds the grant",
        "unsupported_grant_type" => "the grant type is not supported",
        "invalid_token" => "the access token is invalid, expired or revoked",
        "authorization_pending" => "the user has not yet approved the device",
        "slow_down" => "poll less often",
        "access_denied" => "the user denied the request",
        "expired_token" => "the device code has expired",
        _ => "the request was refused",
    };
    if matches!(code, "invalid_client" | "invalid_token") {
        Error::unauthenticated(code, message)
    } else {
        Error::invalid(code, message)
    }
}
pub(crate) fn malformed() -> Error {
    Error::internal("corrupt_row", "a stored OIDC grant is malformed")
}
pub(crate) fn too_large() -> Error {
    Error::internal(
        "read_limit",
        "a stored OIDC grant exceeds the configured size",
    )
}
pub(crate) fn credential() -> Error {
    Error::internal("credential", "a credential digest could not be computed")
}
pub(crate) fn random() -> Error {
    Error::internal("random", "the random source is unavailable")
}
pub(crate) fn clock() -> Error {
    Error::internal("clock", "invalid system clock")
}
pub(crate) fn signing(error: BrokerAccessIssueError) -> Error {
    match error {
        BrokerAccessIssueError::Deadline => Error::deadline(),
        _ => Error::internal("signing", "a token could not be signed"),
    }
}
/// Fails with `too_large` when a stored or new JSON value exceeds `cap` bytes.
pub(crate) fn within(text: &str, cap: i64) -> Result<(), Error> {
    if i64::try_from(text.len()).map_err(|_| too_large())? > cap {
        return Err(too_large());
    }
    Ok(())
}
/// Whole seconds of a positive microsecond timestamp.
pub(crate) fn seconds(micros: i64) -> Result<u64, Error> {
    if micros <= 0 {
        return Err(clock());
    }
    u64::try_from(micros / 1_000_000).map_err(|_| clock())
}
pub(crate) fn nonempty(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}
/// A fresh opaque secret: 32 random bytes, base64url.
pub(crate) fn secret() -> Result<Zeroizing<String>, Error> {
    new_local_auth_challenge().map_err(|_| random())
}

impl Control {
    /// The per-parameter (and summed) byte budget of OAuth requests, when the OpenID
    /// Provider is configured.
    pub fn oidc_parameter_bytes(&self) -> Option<usize> {
        self.oidc_settings()
            .map(|oidc| oidc.authorization.limits.parameter_bytes())
    }
    pub(crate) fn oidc(&self) -> Result<&Oidc, Error> {
        self.oidc_settings().ok_or_else(|| {
            Error::unavailable("oidc_unavailable", "the OpenID Provider is not configured")
        })
    }
    pub(crate) fn native_verifier(&self) -> Result<&BrokerAccessVerifier, Error> {
        self.native().ok_or_else(|| {
            Error::unavailable("oidc_unavailable", "the OpenID Provider is not configured")
        })
    }
    /// The hex digest of `raw` in the `kind` domain.
    pub(crate) fn digest(&self, kind: TokenKind, raw: &str) -> Result<String, Error> {
        self.digester()
            .token(kind, raw.as_bytes())
            .map(|digest| digest.to_sql_hex())
            .map_err(|_| credential())
    }
    /// The pairwise OIDC subject of `principal`.
    pub(crate) fn oidc_subject(&self, principal: &OidcPrincipal) -> Result<String, Error> {
        self.digester()
            .oidc_subject(
                principal.issuer().as_bytes(),
                principal.subject().as_bytes(),
            )
            .map(|subject| subject.as_str().to_owned())
            .map_err(|_| credential())
    }
    /// Signs an access JWT for `principal`.
    pub(crate) fn sign_access(
        &self,
        token: &NewToken<'_>,
        scope: &str,
        jti: &str,
        expires_at: i64,
    ) -> Result<Zeroizing<String>, Error> {
        let p = token.principal;
        let access = self
            .oidc()?
            .issuer
            .sign_access(
                BrokerAccessTokenInput {
                    subject: token.oidc_subject,
                    client_id: token.client_id,
                    resource: token.resource,
                    scope,
                    jti,
                    issued_at: seconds(token.created_at)?,
                    expires_at: seconds(expires_at)?,
                    preferred_username: Some(p.username()),
                    name: nonempty(p.name().trim()),
                    email: nonempty(p.email().trim()),
                    organization: nonempty(p.organization().trim()),
                    groups: p.teams(),
                    roles: p.roles(),
                },
                self.deadline(),
            )
            .map_err(signing)?;
        Ok(Zeroizing::new(access))
    }
}

static USER: Sql = Sql::new(
    "SELECT username,subject,identity_kind,enabled,password_change_required,revision,name,email,\
     organization,teams_json FROM local_users WHERE subject=$1",
);
static USER_LOCKED: Sql = Sql::new(
    "SELECT username,subject,identity_kind,enabled,password_change_required,revision,name,email,\
     organization,teams_json FROM local_users WHERE subject=$1 FOR UPDATE",
);
static ROLES: Sql = Sql::new("SELECT role FROM role_assignments WHERE subject=$1 ORDER BY role");

/// The current profile of the local user a grant names, or `None` when that user is gone,
/// disabled, renamed, changed (`revision`) or owes a password change. `lock` takes the user
/// row first, the order every writer of a user's tokens follows.
pub(crate) async fn current_principal(
    tx: &mut Tx,
    subject: &str,
    username: &str,
    revision: i64,
    cap: i64,
    lock: bool,
) -> Result<Option<OidcPrincipal>, Error> {
    let sql = if lock { &USER_LOCKED } else { &USER };
    let Some(mut row) = tx.one(sql, &[subject.into()]).await? else {
        return Ok(None);
    };
    let current = row.text(0)? == username
        && row.text(1)? == subject
        && row.text(2)? == "human"
        && row.bool(3)?
        && !row.bool(4)?
        && row.int(5)? == revision
        && revision >= 1
        && safe_identity_segment(username, 128)
        && valid_identity_subject(subject, 512);
    if !current {
        return Ok(None);
    }
    let teams_json = row.text(9)?;
    within(teams_json, cap)?;
    let teams: Vec<String> = serde_json::from_str(teams_json).map_err(|_| malformed())?;
    let mut seen = HashSet::new();
    let teams = teams
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && seen.insert(*s))
        .map(str::to_owned)
        .collect();
    let mut profile = |index| -> Result<String, Error> {
        let value = row.take_text(index)?;
        if value.chars().count() > 512 {
            return Err(malformed());
        }
        Ok(value)
    };
    let (name, email, organization) = (profile(6)?, profile(7)?, profile(8)?);
    let mut roles = vec!["user".to_owned()];
    for row in tx.all(&ROLES, &[format!("local|{subject}").into()]).await? {
        let role = row.text(0)?;
        if role.is_empty()
            || role.trim() != role
            || role.chars().count() > 128
            || role.contains('\0')
        {
            return Err(malformed());
        }
        if !roles.iter().any(|r| r == role) {
            roles.push(role.to_owned());
        }
    }
    roles.sort_unstable();
    within(
        &serde_json::to_string(&roles).map_err(|_| malformed())?,
        cap,
    )?;
    Ok(Some(OidcPrincipal::Local(LocalPrincipal {
        issuer: "local".into(),
        subject: subject.to_owned(),
        username: username.to_owned(),
        local_user_revision: revision,
        name,
        email,
        organization,
        teams,
        roles,
    })))
}

/// The columns of one `local_tokens` row.
pub(crate) struct NewToken<'a> {
    pub(crate) principal: &'a OidcPrincipal,
    pub(crate) oidc_subject: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) audience: &'a str,
    pub(crate) resource: Option<&'a str>,
    pub(crate) principal_json: &'a str,
    pub(crate) scopes_json: &'a str,
    pub(crate) family: &'a str,
    pub(crate) auth_time: i64,
    pub(crate) created_at: i64,
}
static INSERT_TOKEN: Sql = Sql::new(
    "INSERT INTO local_tokens(token_hash,token_id,token_kind,subject,oidc_subject,principal_json,\
     client_id,audience,resource,scopes_json,local_user_revision,family_id,auth_time,expires_at,\
     created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
);
impl NewToken<'_> {
    pub(crate) async fn insert(
        &self,
        tx: &mut Tx,
        hash: String,
        id: &str,
        kind: &str,
        expires_at: i64,
    ) -> Result<(), Error> {
        tx.exec(
            &INSERT_TOKEN,
            &[
                hash.into(),
                id.into(),
                kind.into(),
                self.principal.subject().into(),
                self.oidc_subject.into(),
                self.principal_json.into(),
                self.client_id.into(),
                self.audience.into(),
                self.resource.unwrap_or("").into(),
                self.scopes_json.into(),
                self.principal.revision().into(),
                self.family.into(),
                self.auth_time.into(),
                expires_at.into(),
                self.created_at.into(),
            ],
        )
        .await?;
        Ok(())
    }
}

/// Runs a revoking `UPDATE` until it changes nothing. Under READ COMMITTED each statement
/// sees the rows that writers it waited for have committed meanwhile, so a generation
/// minted concurrently by a refresh is revoked too. SQLite serialises writers anyway.
pub(crate) async fn revoke_all(
    tx: &mut Tx,
    sql: &'static Sql,
    params: &[Value],
) -> Result<u64, Error> {
    let mut total = 0;
    loop {
        let changed = tx.exec(sql, params).await?;
        if changed == 0 {
            return Ok(total);
        }
        total += changed;
    }
}

/// An `oidc_access` row, compared with the verified JWT that names it.
#[derive(PartialEq, Eq)]
pub(crate) struct AccessRow {
    pub(crate) id: String,
    pub(crate) subject: String,
    pub(crate) oidc_subject: String,
    pub(crate) client: String,
    pub(crate) audience: String,
    pub(crate) resource: String,
    pub(crate) principal: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) revision: i64,
    pub(crate) expires_at: i64,
    pub(crate) created_at: i64,
    pub(crate) revoked: bool,
}
pub(crate) static ACCESS: Sql = Sql::new(
    "SELECT token_id,subject,oidc_subject,client_id,audience,resource,principal_json,scopes_json,\
     local_user_revision,expires_at,created_at,auth_time,revoked_at FROM local_tokens \
     WHERE token_hash=$1 AND token_kind='oidc_access'",
);
impl AccessRow {
    pub(crate) fn decode(mut row: Row, cap: i64) -> Result<Self, Error> {
        let created_at = row.int(10)?;
        let expires_at = row.int(9)?;
        let auth_time = row.int(11)?;
        let revoked = row.opt_int(12)?;
        within(row.text(6)?, cap)?;
        within(row.text(7)?, cap)?;
        if created_at <= 0
            || expires_at <= created_at
            || auth_time <= 0
            || auth_time > created_at
            || revoked.is_some_and(|v| v < created_at)
        {
            return Err(malformed());
        }
        Ok(Self {
            scopes: serde_json::from_str(row.text(7)?).map_err(|_| malformed())?,
            id: row.take_text(0)?,
            subject: row.take_text(1)?,
            oidc_subject: row.take_text(2)?,
            client: row.take_text(3)?,
            audience: row.take_text(4)?,
            resource: row.take_text(5)?,
            principal: row.take_text(6)?,
            revision: row.int(8)?,
            expires_at,
            created_at,
            revoked: revoked.is_some(),
        })
    }
    /// The row is live and matches every claim of `access`.
    pub(crate) fn matches(
        &self,
        access: &crate::NativeClaims,
        api_audience: &str,
        now: i64,
    ) -> Result<bool, Error> {
        if now < self.created_at {
            return Err(clock());
        }
        let expiry = access
            .expires_at
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|v| i64::try_from(v.as_secs()).ok())
            .and_then(|v| v.checked_mul(1_000_000));
        Ok(!self.revoked
            && self.expires_at > now
            && Some(self.expires_at) == expiry
            && self.id == access.jti
            && self.oidc_subject == access.subject
            && self.client == access.client_id
            && self.audience == api_audience
            && self.scopes == access.scopes
            && access.matches_oidc_resource(api_audience, &self.resource))
    }
    /// The stored principal, consistent with the row and its pairwise subject.
    pub(crate) fn principal(&self, control: &Control) -> Result<Option<OidcPrincipal>, Error> {
        let principal = OidcPrincipal::parse(&self.principal)?;
        let consistent = self.subject == principal.subject()
            && self.revision == principal.revision()
            && self.oidc_subject == control.oidc_subject(&principal)?;
        Ok(consistent.then_some(principal))
    }
}
