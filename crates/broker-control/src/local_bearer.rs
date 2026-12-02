//! Local opaque bearers: a token row and the current local user, read on every request.
use crate::{
    LocalIdentityKind,
    db::{self, Db, Row, Sql},
    error::Error,
    flow::now_micros,
    identity::{safe_identity_segment, valid_identity_subject},
};
use broker_security::{CredentialDigester, TokenKind};
use serde::Deserialize;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const LOCAL_ISSUER: &str = "local";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalBearerKind {
    Access,
    ServiceCredential,
    /// A per-job token of the indexing bot.
    IndexingJob,
}
impl LocalBearerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::ServiceCredential => "service",
            Self::IndexingJob => "indexing_job",
        }
    }
    pub const fn token_kind(self) -> TokenKind {
        match self {
            Self::Access => TokenKind::LocalAccess,
            Self::ServiceCredential => TokenKind::ServiceCredential,
            Self::IndexingJob => TokenKind::IndexingJob,
        }
    }
    const fn identity_kind(self) -> LocalIdentityKind {
        match self {
            Self::Access => LocalIdentityKind::Human,
            Self::ServiceCredential | Self::IndexingJob => LocalIdentityKind::Service,
        }
    }
}
/// The bearer kind its exact prefix selects; anything else is not a local bearer.
pub(crate) fn kind(raw: &str) -> Option<LocalBearerKind> {
    if raw.starts_with("gb_at_") {
        Some(LocalBearerKind::Access)
    } else if raw.starts_with("gb_sc_") {
        Some(LocalBearerKind::ServiceCredential)
    } else if raw.starts_with("gb_ij_") {
        Some(LocalBearerKind::IndexingJob)
    } else {
        None
    }
}

/// A local user authenticated by a current, unrevoked bearer.
pub struct LocalUser {
    pub(crate) bearer: LocalBearerKind,
    pub(crate) username: String,
    pub(crate) subject: String,
    pub(crate) kind: LocalIdentityKind,
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) organization: String,
    pub(crate) teams: Vec<String>,
    pub(crate) revision: i64,
    pub(crate) audience: String,
    /// Trimmed, sorted and deduplicated.
    pub(crate) scopes: Vec<String>,
    pub(crate) expires_at: SystemTime,
}
broker_security::redacted!(LocalUser);
impl LocalUser {
    pub fn issuer(&self) -> &'static str {
        LOCAL_ISSUER
    }
    pub fn bearer(&self) -> LocalBearerKind {
        self.bearer
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn kind(&self) -> LocalIdentityKind {
        self.kind
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn email(&self) -> &str {
        &self.email
    }
    pub fn organization(&self) -> &str {
        &self.organization
    }
    pub fn teams(&self) -> &[String] {
        &self.teams
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn audience(&self) -> &str {
        &self.audience
    }
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
}

// Old profile fields stay typed but never replace the current user's attributes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPrincipal {
    issuer: String,
    subject: String,
    #[serde(rename = "username")]
    _username: String,
    #[serde(rename = "auth_method")]
    _auth_method: String,
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(rename = "email")]
    _email: Option<String>,
    #[serde(rename = "organization")]
    _organization: Option<String>,
    #[serde(rename = "teams")]
    _teams: Option<Vec<String>>,
    #[serde(rename = "scopes")]
    _scopes: Option<Vec<String>>,
    #[serde(rename = "roles")]
    _roles: Option<Vec<String>>,
    #[serde(rename = "roles_from_claim")]
    _roles_from_claim: Option<bool>,
    #[serde(rename = "role_claim_selector")]
    _role_claim_selector: Option<String>,
    local_user_revision: Option<i64>,
}
fn json<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, Error> {
    serde_json::from_str(text).map_err(db::corrupt)
}
pub(crate) fn normalize(values: &mut Vec<String>) {
    for value in values.iter_mut() {
        if value.trim() != value.as_str() {
            *value = value.trim().to_owned();
        }
    }
    values.retain(|v| !v.is_empty());
    values.sort_unstable();
    values.dedup();
}

static STATE: Sql = Sql::new(
    "SELECT t.token_kind,t.subject,t.audience,t.local_user_revision,t.expires_at,t.revoked_at,\
     t.principal_json,t.scopes_json,u.username,u.subject,u.identity_kind,u.name,u.email,\
     u.organization,u.enabled,u.revision,u.teams_json \
     FROM local_tokens t LEFT JOIN local_users u ON u.subject=t.subject WHERE t.token_hash=$1",
);

/// Authenticates `raw` against its token row and the current user: right kind, issuer,
/// audience and user revision, enabled, unrevoked, unexpired, carrying every required scope
/// exactly as stored.
pub(crate) async fn verify(
    db: &Db,
    digester: &CredentialDigester,
    kind: LocalBearerKind,
    raw: &str,
    audience: &str,
    required: &[String],
    deadline: Instant,
) -> Result<LocalUser, Error> {
    let hash = digester
        .token(kind.token_kind(), raw.as_bytes())
        .map_err(|_| Error::unauthorized())?
        .to_sql_hex();
    let mut tx = db.read(deadline).await?;
    let row = tx.one(&STATE, &[hash.into()]).await?;
    tx.commit().await?;
    let user = decode(
        row.ok_or_else(Error::unauthorized)?,
        kind,
        audience,
        required,
    )?;
    user.ok_or_else(Error::unauthorized)
}

fn decode(
    mut row: Row,
    kind: LocalBearerKind,
    audience: &str,
    required: &[String],
) -> Result<Option<LocalUser>, Error> {
    if row.text(0)? != kind.as_str() {
        return Ok(None);
    }
    let principal: StoredPrincipal = json(row.text(6)?)?;
    if principal.issuer != LOCAL_ISSUER {
        return Ok(None);
    }
    let subject = row.take_text(1)?;
    let revision = row.int(3)?;
    if !valid_identity_subject(&subject, 512) || revision < 1 {
        return Err(db::corrupt(()));
    }
    if principal.subject != subject || principal.local_user_revision != Some(revision) {
        return Ok(None);
    }
    let raw_scopes: Vec<String> = json(row.text(7)?)?;
    let expires_at = u64::try_from(row.int(4)?).map_err(db::corrupt)?;
    // Windows' SystemTime ends in year 30828; a stored expiry past the platform's range is corrupt.
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_micros(expires_at))
        .ok_or_else(|| db::corrupt(()))?;
    let revoked = row.opt_int(5)?.is_some();
    if row.opt_text(8)?.is_none() {
        return Ok(None);
    }
    let username = row.take_text(8)?;
    let identity_kind = match row.text(10)? {
        "human" => LocalIdentityKind::Human,
        "service" => LocalIdentityKind::Service,
        _ => return Err(db::corrupt(())),
    };
    let enabled = row.int(14)?;
    let current = row.int(15)?;
    if !safe_identity_segment(&username, 128)
        || !valid_identity_subject(row.text(9)?, 512)
        || !matches!(enabled, 0 | 1)
        || current < 1
    {
        return Err(db::corrupt(()));
    }
    let now = now_micros().map_err(|_| Error::internal("clock", "invalid system clock"))?;
    if enabled == 0
        || current != revision
        || row.text(9)? != subject
        || identity_kind != kind.identity_kind()
        || row.text(2)? != audience.trim()
        || revoked
        || u64::try_from(now).is_ok_and(|now| expires_at <= now)
        || required
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .any(|required| !raw_scopes.iter().any(|stored| stored == required))
    {
        return Ok(None);
    }
    let mut teams: Vec<String> = json(row.text(16)?)?;
    normalize(&mut teams);
    let mut scopes = raw_scopes;
    normalize(&mut scopes);
    Ok(Some(LocalUser {
        bearer: kind,
        username,
        subject,
        kind: identity_kind,
        name: row.take_text(11)?,
        email: row.take_text(12)?,
        organization: row.take_text(13)?,
        teams,
        revision: current,
        audience: row.take_text(2)?,
        scopes,
        expires_at: expiry,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Value;
    fn row(principal: &str, scopes: &str) -> Row {
        let text = |v: &str| Value::Text(v.into());
        Row(vec![
            text("access"),
            text("alice-subject"),
            text("aud"),
            Value::Int(1),
            // 2100-01-01T00:00:00Z, inside every platform's SystemTime range.
            Value::Int(4_102_444_800_000_000),
            Value::Null,
            text(principal),
            text(scopes),
            text("alice"),
            text("alice-subject"),
            text("human"),
            text("Alice"),
            text(""),
            text("org"),
            Value::Int(1),
            Value::Int(1),
            text(r#"[" team ","","team","a,b"," z "]"#),
        ])
    }
    const PRINCIPAL: &str = r#"{"issuer":"local","subject":"alice-subject","username":"old","auth_method":"local-token","local_user_revision":1}"#;
    const SCOPES: &str = r#"[" padded ","exact","a,b","exact",""]"#;
    fn decoded(row: Row, required: &[&str]) -> Result<Option<LocalUser>, Error> {
        let required: Vec<String> = required.iter().map(|s| (*s).into()).collect();
        decode(row, LocalBearerKind::Access, " aud ", &required)
    }
    #[test]
    fn current_user_attributes_and_exact_stored_scopes_decide() {
        let user = decoded(row(PRINCIPAL, SCOPES), &[" exact ", "", "a,b"])
            .unwrap()
            .unwrap();
        assert_eq!(user.teams(), ["a,b", "team", "z"]);
        assert_eq!(user.scopes(), ["a,b", "exact", "padded"]);
        assert_eq!((user.username(), user.issuer()), ("alice", "local"));
        assert_eq!(format!("{user:?}"), "LocalUser([REDACTED])");
        for required in ["padded", "a", "EXACT"] {
            assert!(
                decoded(row(PRINCIPAL, SCOPES), &[required])
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            decode(
                row(PRINCIPAL, SCOPES),
                LocalBearerKind::ServiceCredential,
                "aud",
                &[]
            )
            .unwrap()
            .is_none()
        );
        let mut revoked = row(PRINCIPAL, SCOPES);
        revoked.0[5] = Value::Int(0);
        assert!(decoded(revoked, &[]).unwrap().is_none());
        let mut expired = row(PRINCIPAL, SCOPES);
        expired.0[4] = Value::Int(1);
        assert!(decoded(expired, &[]).unwrap().is_none());
        let mut disabled = row(PRINCIPAL, SCOPES);
        disabled.0[14] = Value::Int(0);
        assert!(decoded(disabled, &[]).unwrap().is_none());
        let mut stale = row(PRINCIPAL, SCOPES);
        stale.0[15] = Value::Int(2);
        assert!(decoded(stale, &[]).unwrap().is_none());
        let mut missing = row(PRINCIPAL, SCOPES);
        missing.0[8] = Value::Null;
        assert!(decoded(missing, &[]).unwrap().is_none());
    }
    #[test]
    fn malformed_stored_values_are_errors_not_denials() {
        for bad in [
            r#"{"issuer":"local","subject":"s","username":"u"}"#,
            r#"{"issuer":"local","subject":"s","username":"u","auth_method":"x","name":5}"#,
            r#"{"issuer":"local","subject":"s","username":"u","auth_method":"x","local_user_revision":"1"}"#,
            r#"{"issuer":"local","issuer":"other","subject":"s","username":"u","auth_method":"x"}"#,
            r#"{"issuer":"local","subject":"s","username":"u","auth_method":"x","extra":true}"#,
        ] {
            assert!(decoded(row(bad, SCOPES), &[]).is_err(), "{bad}");
        }
        for bad in ["null", "{}", "[1]", r#""a,b""#] {
            assert!(decoded(row(PRINCIPAL, bad), &[]).is_err(), "{bad}");
        }
        let mut kind = row(PRINCIPAL, SCOPES);
        kind.0[10] = Value::Text("robot".into());
        assert!(decoded(kind, &[]).is_err());
        let mut negative = row(PRINCIPAL, SCOPES);
        negative.0[4] = Value::Int(-1);
        assert!(decoded(negative, &[]).is_err());
    }
    #[test]
    fn only_exact_prefixes_select_a_local_bearer() {
        assert_eq!(kind("gb_at_x"), Some(LocalBearerKind::Access));
        assert_eq!(kind("gb_sc_x"), Some(LocalBearerKind::ServiceCredential));
        assert_eq!(kind("gb_ij_x"), Some(LocalBearerKind::IndexingJob));
        for raw in [
            "",
            "gb_rt_x",
            "GB_AT_x",
            " gb_at_x",
            "opaque",
            "eyJ.jwt.token",
        ] {
            assert_eq!(kind(raw), None);
        }
    }
}
