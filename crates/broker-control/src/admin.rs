//! Administrative callers.
//!
//! Every administrative request resolves its credential (an admin cookie or a bearer) to an
//! [`AdminSession`]: who the caller is and the roles and permissions they hold now. Routes
//! then check one permission with [`Control::authorize_admin`]. Cookie sessions are issued
//! after a local or upstream browser login and carry a CSRF token that every cookie write
//! must echo.
use crate::{
    Accept, CompletedLocalLogin, Control, FlowPurpose, Principal, SystemAction, SystemPermission,
    VerifiedUpstreamLogin,
    db::{self, Row, Sql, Tx},
    error::Error,
    flow::now,
    identity::safe_identity_segment,
    local_bearer::{self, normalize},
    local_users::{self, Key, LocalUserRow},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_security::{LocalAuthBinding, LocalAuthPurpose, TokenKind};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The longest an admin cookie session may last.
pub const ADMIN_COOKIE_MAX_LIFETIME: Duration = Duration::from_secs(168 * 3600);

/// The credential an administrative request presented.
#[derive(Clone, Copy)]
pub enum AdminCredential<'a> {
    /// The `graphit_admin_session` cookie value.
    Cookie(&'a str),
    /// The `Authorization: Bearer` value.
    Bearer(&'a str),
}
impl std::fmt::Debug for AdminCredential<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminCredential([REDACTED])")
    }
}

/// Which credentials administration accepts. Broker JWTs and configured upstream tokens are
/// always accepted.
#[derive(Clone, Debug, Default)]
pub struct AdminAccess {
    /// Admin cookie sessions.
    pub cookies: bool,
    /// Local opaque bearers for this audience.
    pub local_audience: Option<String>,
    /// Scopes a local opaque bearer must carry.
    pub local_scopes: Vec<String>,
}

/// An administrative caller with their current roles and permissions.
pub struct AdminSession {
    /// `local` for local users, otherwise the upstream issuer.
    pub issuer: String,
    pub subject: String,
    pub name: String,
    pub email: String,
    pub username: String,
    pub organization: String,
    pub teams: Vec<String>,
    pub roles: Vec<String>,
    pub permissions: Vec<SystemPermission>,
    /// `claims` when the roles came from upstream token claims, else `database`.
    pub role_source: &'static str,
    /// Cookie sessions only: the token cookie writes must echo in `X-CSRF-Token`.
    pub csrf: Option<Zeroizing<String>>,
}
broker_security::redacted!(AdminSession);
impl AdminSession {
    pub fn allows(&self, permission: SystemPermission) -> bool {
        self.permissions.contains(&SystemPermission::All) || self.permissions.contains(&permission)
    }
    /// Cookie writes must present the session's CSRF token; bearer callers have none.
    pub fn check_csrf(&self, supplied: Option<&str>) -> Result<(), Error> {
        let Some(csrf) = &self.csrf else {
            return Ok(());
        };
        let matches = supplied
            .and_then(|value| decode_secret(value).ok())
            .zip(decode_secret(csrf).ok())
            .is_some_and(|(left, right)| bool::from(left.as_ref().ct_eq(right.as_ref())));
        if matches { Ok(()) } else { Err(csrf_failed()) }
    }
}
pub fn csrf_failed() -> Error {
    Error::forbidden("csrf_failed", "Administrative CSRF verification failed")
}

/// A newly issued admin cookie session.
pub struct AdminCookie {
    pub secret: Zeroizing<String>,
    pub expires_at: SystemTime,
}
broker_security::redacted!(AdminCookie);

/// An opaque correlation ID for administrative responses, never a credential.
pub fn new_admin_request_id() -> Result<String, Error> {
    broker_security::new_local_auth_challenge()
        .map(|id| id.to_string())
        .map_err(|_| Error::unavailable("entropy", "administration unavailable"))
}

/// A 32-byte secret in canonical unpadded base64url (43 characters).
pub(crate) fn decode_secret(raw: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let canonical = raw.len() == 43
        && URL_SAFE_NO_PAD
            .decode_slice(raw, bytes.as_mut())
            .is_ok_and(|size| size == 32)
        && URL_SAFE_NO_PAD.encode(bytes.as_ref()) == raw;
    if canonical {
        Ok(bytes)
    } else {
        Err(Error::unauthorized())
    }
}
pub(crate) fn new_secret() -> Result<Zeroizing<String>, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|_| Error::unavailable("entropy", "administration unavailable"))?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}
fn micros_to_time(micros: i64) -> Result<SystemTime, Error> {
    u64::try_from(micros)
        .ok()
        .and_then(|micros| UNIX_EPOCH.checked_add(Duration::from_micros(micros)))
        .ok_or_else(|| db::corrupt(()))
}
fn fits(value: &str, chars: usize) -> bool {
    !value.contains('\0') && value.chars().count() <= chars
}

static COOKIE: Sql = Sql::new(
    "SELECT s.subject,s.name,s.email,s.csrf_token,s.expires_at,p.issuer,p.username,\
     p.organization,p.teams_json,p.local_user_revision,c.claim_selector,c.roles_json \
     FROM admin_sessions s LEFT JOIN admin_session_principals p ON p.token_hash=s.token_hash \
     LEFT JOIN admin_session_claim_roles c ON c.token_hash=s.token_hash WHERE s.token_hash=$1",
);
static COOKIE_LOCKED: Sql =
    Sql::new("SELECT csrf_token,expires_at FROM admin_sessions WHERE token_hash=$1 FOR UPDATE");
static DELETE_COOKIE: Sql = Sql::new("DELETE FROM admin_sessions WHERE token_hash=$1");
static INSERT_SESSION: Sql = Sql::new(
    "INSERT INTO admin_sessions(token_hash,subject,name,email,csrf_token,expires_at,created_at) \
     VALUES($1,$2,$3,$4,$5,$6,$7)",
);
static INSERT_PRINCIPAL: Sql = Sql::new(
    "INSERT INTO admin_session_principals(token_hash,issuer,username,organization,teams_json,\
     local_user_revision) VALUES($1,$2,$3,$4,$5,$6)",
);
static INSERT_CLAIMS: Sql = Sql::new(
    "INSERT INTO admin_session_claim_roles(token_hash,claim_selector,roles_json) VALUES($1,$2,$3)",
);

/// A stored cookie session.
struct StoredCookie {
    subject: String,
    name: String,
    email: String,
    csrf: Zeroizing<String>,
    expires_at: i64,
    issuer: String,
    username: String,
    organization: String,
    teams: Vec<String>,
    revision: i64,
    claims: Option<(String, Vec<String>)>,
}
impl StoredCookie {
    fn decode(mut row: Row) -> Result<Self, Error> {
        let mut teams: Vec<String> = serde_json::from_str(row.text(8)?).map_err(db::corrupt)?;
        normalize(&mut teams);
        let claims = match row.opt_text(10)? {
            None => None,
            Some(_) => {
                let selector = row.take_text(10)?;
                let roles: Vec<String> =
                    serde_json::from_str(row.text(11)?).map_err(db::corrupt)?;
                Some((selector, roles))
            }
        };
        let stored = Self {
            subject: row.take_text(0)?,
            name: row.take_text(1)?,
            email: row.take_text(2)?,
            csrf: Zeroizing::new(row.take_text(3)?),
            expires_at: row.int(4)?,
            issuer: row.take_text(5)?,
            username: row.take_text(6)?,
            organization: row.take_text(7)?,
            teams,
            revision: row.int(9)?,
            claims,
        };
        let local = stored.issuer == local_bearer::LOCAL_ISSUER;
        if decode_secret(&stored.csrf).is_err() || (!local && stored.revision != 0) {
            return Err(db::corrupt(()));
        }
        Ok(stored)
    }
}

/// What a new cookie session records about its owner.
struct NewCookie {
    issuer: String,
    subject: String,
    name: String,
    email: String,
    username: String,
    organization: String,
    teams: Vec<String>,
    revision: i64,
    claims: Option<(String, Vec<String>)>,
}

impl Control {
    /// Resolves an administrative credential to the caller and their current roles.
    pub async fn admin_session(
        &self,
        credential: AdminCredential<'_>,
        access: &AdminAccess,
    ) -> Result<AdminSession, Error> {
        match credential {
            AdminCredential::Cookie(raw) if access.cookies => self.cookie_session(raw).await,
            AdminCredential::Cookie(_) => Err(Error::unauthorized()),
            AdminCredential::Bearer(raw) => {
                let accept = if local_bearer::kind(raw).is_some() {
                    Accept {
                        local: access.local_audience.clone(),
                        scopes: access.local_scopes.clone(),
                        ..Accept::default()
                    }
                } else {
                    Accept {
                        native: true,
                        upstream: true,
                        ..Accept::default()
                    }
                };
                let principal = self.authenticate(raw, &accept).await?;
                self.principal_session(principal).await
            }
        }
    }

    /// Checks one administrative permission. A denial is Forbidden.
    pub fn authorize_admin(
        &self,
        session: &AdminSession,
        permission: SystemPermission,
    ) -> Result<(), Error> {
        if session.allows(permission) {
            Ok(())
        } else {
            Err(Error::denied())
        }
    }

    async fn principal_session(&self, principal: Principal) -> Result<AdminSession, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let session = match principal {
            Principal::Native(claims) => {
                // A Broker JWT names its local user by username and carries the user's
                // pseudonymous subject.
                let username = claims
                    .username
                    .as_deref()
                    .filter(|u| safe_identity_segment(u, 128))
                    .ok_or_else(Error::denied)?;
                let user = local_users::read(&mut tx, Key::Username(username), false)
                    .await?
                    .ok_or_else(Error::denied)?;
                let pseudonym = self
                    .digester()
                    .oidc_subject(
                        local_bearer::LOCAL_ISSUER.as_bytes(),
                        user.subject.as_bytes(),
                    )
                    .map_err(db::corrupt)?;
                if !user.enabled || pseudonym.as_str() != claims.subject {
                    return Err(Error::denied());
                }
                local_session(&mut tx, user, None).await?
            }
            Principal::Local(user) => {
                let (roles, permissions) =
                    local_users::roles(&mut tx, &format!("local|{}", user.subject), None).await?;
                AdminSession {
                    issuer: local_bearer::LOCAL_ISSUER.into(),
                    subject: user.subject,
                    name: user.name,
                    email: user.email,
                    username: user.username,
                    organization: user.organization,
                    teams: user.teams,
                    roles,
                    permissions,
                    role_source: "database",
                    csrf: None,
                }
            }
            Principal::Upstream(user) => {
                let canonical = format!("{}|{}", user.issuer, user.subject);
                let (roles, permissions) =
                    local_users::roles(&mut tx, &canonical, user.roles.as_deref()).await?;
                AdminSession {
                    role_source: if user.roles.is_some() {
                        "claims"
                    } else {
                        "database"
                    },
                    issuer: user.issuer,
                    subject: user.subject,
                    name: user.name,
                    email: user.email,
                    username: user.username,
                    organization: user.organization,
                    teams: user.teams,
                    roles,
                    permissions,
                    csrf: None,
                }
            }
        };
        tx.commit().await?;
        Ok(session)
    }

    fn cookie_hash(&self, raw: &str) -> Result<String, Error> {
        decode_secret(raw)?;
        Ok(self
            .digester()
            .token(TokenKind::AdminSession, raw.as_bytes())
            .map_err(|_| Error::unauthorized())?
            .to_sql_hex())
    }

    /// The cookie's session, read fresh. An expired session is deleted.
    async fn cookie_session(&self, raw: &str) -> Result<AdminSession, Error> {
        let hash = self.cookie_hash(raw)?;
        let mut tx = self.db().read(self.deadline()).await?;
        let Some(row) = tx.one(&COOKIE, &[hash.as_str().into()]).await? else {
            tx.commit().await?;
            return Err(Error::unauthorized());
        };
        if row.opt_text(5)?.is_none() {
            return Err(db::corrupt(()));
        }
        let stored = StoredCookie::decode(row)?;
        if stored.expires_at <= now()? {
            tx.commit().await?;
            let mut tx = self.db().write(self.deadline()).await?;
            tx.exec(&DELETE_COOKIE, &[hash.into()]).await?;
            tx.commit().await?;
            return Err(Error::unauthorized());
        }
        let session = if stored.issuer == local_bearer::LOCAL_ISSUER {
            if stored.claims.is_some() {
                return Err(Error::unauthorized());
            }
            // The user must still be the one who signed in: same revision, still allowed.
            let user = local_users::read(&mut tx, Key::Subject(&stored.subject), false)
                .await?
                .filter(|user| user.can_sign_in() && user.revision == stored.revision)
                .ok_or_else(Error::unauthorized)?;
            local_session(&mut tx, user, Some(stored.csrf)).await?
        } else {
            // A federated session stays valid while its issuer is configured and, when the
            // provider has a role claim, while the session recorded roles from that claim.
            let selector = self
                .upstream()
                .and_then(|upstream| upstream.cookie_role_selector(&stored.issuer))
                .ok_or_else(Error::unauthorized)?;
            let claimed = match (selector, &stored.claims) {
                (None, _) => None,
                (Some(selector), Some((stored, roles))) if stored == selector => {
                    Some(roles.as_slice())
                }
                _ => return Err(Error::unauthorized()),
            };
            let canonical = format!("{}|{}", stored.issuer, stored.subject);
            let (roles, permissions) = local_users::roles(&mut tx, &canonical, claimed).await?;
            AdminSession {
                role_source: if claimed.is_some() {
                    "claims"
                } else {
                    "database"
                },
                issuer: stored.issuer,
                subject: stored.subject,
                name: stored.name,
                email: stored.email,
                username: stored.username,
                organization: stored.organization,
                teams: stored.teams,
                roles,
                permissions,
                csrf: Some(stored.csrf),
            }
        };
        tx.commit().await?;
        Ok(session)
    }

    /// Issues an admin cookie session after a completed local administrative login.
    /// With `mfa_required`, the login must have verified a second factor.
    pub async fn issue_local_admin_cookie(
        &self,
        login: &CompletedLocalLogin,
        mfa_required: bool,
        ttl: Duration,
    ) -> Result<AdminCookie, Error> {
        if !matches!(login.purpose, LocalAuthPurpose::AdminLogin)
            || login
                .verify_binding(self.digester(), LocalAuthBinding::AdminLogin)
                .is_err()
            || (mfa_required && !login.factor_verified)
        {
            return Err(Error::unauthorized());
        }
        let mut tx = self.db().write(self.deadline()).await?;
        let user = local_users::read(&mut tx, Key::Subject(&login.subject), true)
            .await?
            .filter(|user| user.can_sign_in() && user.revision == login.revision)
            .ok_or_else(Error::unauthorized)?;
        let owner = NewCookie {
            issuer: local_bearer::LOCAL_ISSUER.into(),
            subject: user.subject,
            name: user.name,
            email: user.email,
            username: user.username,
            organization: user.organization,
            teams: user.teams,
            revision: user.revision,
            claims: None,
        };
        self.insert_cookie(tx, owner, None, ttl).await
    }

    /// Issues an admin cookie session after an upstream browser login for administration.
    pub async fn issue_upstream_admin_cookie(
        &self,
        login: &VerifiedUpstreamLogin,
        ttl: Duration,
    ) -> Result<AdminCookie, Error> {
        let upstream = self.upstream().ok_or_else(Error::unauthorized)?;
        if login.purpose() != FlowPurpose::Admin {
            return Err(Error::unauthorized());
        }
        login.check(upstream).map_err(|error| match error {
            crate::ControlError::Deadline => Error::deadline(),
            _ => Error::unauthorized(),
        })?;
        let claims = match (login.role_selector(), login.claim_roles()) {
            (Some(selector), Some(roles)) => Some((selector.to_owned(), roles.to_vec())),
            (None, None) => None,
            _ => return Err(Error::unauthorized()),
        };
        let profile = login.profile();
        let mut teams = login.teams().to_vec();
        normalize(&mut teams);
        let owner = NewCookie {
            issuer: login.issuer().to_owned(),
            subject: profile.subject.clone(),
            name: profile.name.clone(),
            email: profile.email.clone(),
            username: login.username().to_owned(),
            organization: login.organization().to_owned(),
            teams,
            revision: 0,
            claims,
        };
        let valid = fits(&owner.issuer, 1024)
            && !owner.subject.is_empty()
            && fits(&owner.subject, 512)
            && [
                &owner.name,
                &owner.email,
                &owner.username,
                &owner.organization,
            ]
            .iter()
            .all(|value| fits(value, 512))
            && owner.claims.as_ref().is_none_or(|(selector, roles)| {
                !selector.is_empty()
                    && fits(selector, 4096)
                    && roles.iter().all(|r| safe_identity_segment(r, 128))
            });
        if !valid {
            return Err(Error::unauthorized());
        }
        let tx = self.db().write(self.deadline()).await?;
        let claimed = owner.claims.as_ref().map(|(_, roles)| roles.clone());
        self.insert_cookie(tx, owner, claimed, ttl).await
    }

    async fn insert_cookie(
        &self,
        mut tx: Tx,
        owner: NewCookie,
        claimed: Option<Vec<String>>,
        ttl: Duration,
    ) -> Result<AdminCookie, Error> {
        let canonical = format!("{}|{}", owner.issuer, owner.subject);
        let (_, permissions) = local_users::roles(&mut tx, &canonical, claimed.as_deref()).await?;
        let reader = permissions.contains(&SystemPermission::All)
            || permissions.contains(&SystemPermission::Action(SystemAction::SessionRead));
        if !reader {
            return Err(Error::denied());
        }
        let secret = new_secret()?;
        let csrf = new_secret()?;
        let hash = self.cookie_hash(&secret)?;
        let created = now()?;
        let ttl = i64::try_from(ttl.min(ADMIN_COOKIE_MAX_LIFETIME).as_micros())
            .map_err(|_| db::corrupt(()))?;
        let expires = created + ttl;
        let teams = serde_json::to_string(&owner.teams).map_err(db::corrupt)?;
        tx.exec(
            &INSERT_SESSION,
            &[
                hash.as_str().into(),
                owner.subject.into(),
                owner.name.into(),
                owner.email.into(),
                csrf.as_str().into(),
                expires.into(),
                created.into(),
            ],
        )
        .await?;
        tx.exec(
            &INSERT_PRINCIPAL,
            &[
                hash.as_str().into(),
                owner.issuer.into(),
                owner.username.into(),
                owner.organization.into(),
                teams.into(),
                owner.revision.into(),
            ],
        )
        .await?;
        if let Some((selector, roles)) = owner.claims {
            let roles = serde_json::to_string(&roles).map_err(db::corrupt)?;
            tx.exec(
                &INSERT_CLAIMS,
                &[hash.into(), selector.into(), roles.into()],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(AdminCookie {
            secret,
            expires_at: micros_to_time(expires)?,
        })
    }

    /// Ends a cookie session. A live session must present its CSRF token; an absent,
    /// expired or malformed cookie only needs clearing.
    pub async fn admin_logout(&self, raw: &str, csrf: Option<&str>) -> Result<(), Error> {
        let Ok(hash) = self.cookie_hash(raw) else {
            return Ok(());
        };
        let mut tx = self.db().write(self.deadline()).await?;
        if let Some(row) = tx.one(&COOKIE_LOCKED, &[hash.as_str().into()]).await? {
            let stored = Zeroizing::new(row.text(0)?.to_owned());
            if row.int(1)? > now()? {
                let supplied = csrf.and_then(|value| decode_secret(value).ok());
                let stored = decode_secret(&stored).map_err(db::corrupt)?;
                let matches = supplied
                    .is_some_and(|supplied| bool::from(supplied.as_ref().ct_eq(stored.as_ref())));
                if !matches {
                    return Err(csrf_failed());
                }
            }
            tx.exec(&DELETE_COOKIE, &[hash.into()]).await?;
        }
        tx.commit().await
    }
}

/// A session for a current local user, with their assigned roles.
async fn local_session(
    tx: &mut Tx,
    user: LocalUserRow,
    csrf: Option<Zeroizing<String>>,
) -> Result<AdminSession, Error> {
    let (roles, permissions) = local_users::roles(tx, &user.canonical(), None).await?;
    Ok(AdminSession {
        issuer: local_bearer::LOCAL_ISSUER.into(),
        subject: user.subject,
        name: user.name,
        email: user.email,
        username: user.username,
        organization: user.organization,
        teams: user.teams,
        roles,
        permissions,
        role_source: "database",
        csrf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secrets_are_canonical_32_byte_base64url() {
        let raw = URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(decode_secret(&raw).is_ok());
        for invalid in [
            format!("{raw}="),
            raw[..42].to_owned(),
            format!("{}B", &raw[..42]),
        ] {
            assert!(decode_secret(&invalid).is_err());
        }
        let secret = new_secret().unwrap();
        assert!(decode_secret(&secret).is_ok());
    }
    #[test]
    fn csrf_is_required_only_for_cookie_sessions() {
        let csrf = new_secret().unwrap();
        let mut session = AdminSession {
            issuer: "local".into(),
            subject: "s".into(),
            name: String::new(),
            email: String::new(),
            username: "u".into(),
            organization: String::new(),
            teams: Vec::new(),
            roles: vec!["user".into()],
            permissions: vec![SystemPermission::Action(SystemAction::SessionRead)],
            role_source: "database",
            csrf: None,
        };
        assert!(session.check_csrf(None).is_ok());
        session.csrf = Some(csrf.clone());
        assert_eq!(session.check_csrf(None).unwrap_err().code, "csrf_failed");
        assert!(session.check_csrf(Some(&new_secret().unwrap())).is_err());
        assert!(session.check_csrf(Some(&csrf)).is_ok());
        assert!(session.allows(SystemPermission::Action(SystemAction::SessionRead)));
        assert!(!session.allows(SystemPermission::Action(SystemAction::UsersWrite)));
        assert_eq!(format!("{session:?}"), "AdminSession([REDACTED])");
    }
}
