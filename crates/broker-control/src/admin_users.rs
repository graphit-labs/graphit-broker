//! Local user, MFA and service-credential administration.
pub(crate) mod validation;
use crate::{
    Control,
    admin_rbac::another_admin,
    admin_read::rfc3339,
    db::{self, Sql, Tx, Value},
    error::Error,
    flow::now,
    identity::safe_identity_segment,
    local_login::invalidate_local_user,
    local_users::{self, Key, LocalUserRow, lock_admin},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_security::TokenKind;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, time::Duration};
use validation::{valid_credential_id, values};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminUserInput {
    pub username: String,
    pub subject: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub teams: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub password_change_required: bool,
}
impl Drop for AdminUserInput {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}
impl fmt::Debug for AdminUserInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminUserInput([REDACTED])")
    }
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminServiceCredentialInput {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub expires_in: i64,
}

/// A newly issued service credential; `token` is shown only once.
#[derive(Serialize)]
pub struct IssuedCredential {
    pub id: String,
    #[serde(serialize_with = "secret")]
    pub token: Zeroizing<String>,
    pub token_type: &'static str,
    pub expires_at: String,
    pub scopes: BTreeSet<String>,
}
broker_security::redacted!(IssuedCredential);
fn secret<S: serde::Serializer>(
    value: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}
/// One service credential of a service identity, without its secret.
#[derive(Debug, Serialize)]
pub struct ServiceCredential {
    pub id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

pub fn user_create_failed() -> Error {
    Error::invalid("user_create_failed", "Could not create local user")
}
pub fn user_update_failed() -> Error {
    Error::invalid("user_update_failed", "Could not update local user")
}
pub fn user_delete_failed() -> Error {
    Error::invalid("user_delete_failed", "Could not delete local user")
}
pub fn mfa_reset_failed() -> Error {
    Error::invalid("mfa_reset_failed", "Could not reset local MFA")
}
pub fn invalid_credential() -> Error {
    Error::invalid("invalid_credential", "Invalid service credential request")
}
pub fn credential_create_failed() -> Error {
    Error::invalid(
        "credential_create_failed",
        "Could not create service credential",
    )
}
pub fn credential_revoke_failed() -> Error {
    Error::invalid(
        "credential_revoke_failed",
        "Could not revoke service credential",
    )
}
pub fn credentials_read_failed() -> Error {
    Error::internal(
        "credentials_read_failed",
        "Could not list service credentials",
    )
}
fn service_identity_not_found() -> Error {
    Error::not_found(
        "service_identity_not_found",
        "Service identity does not exist",
    )
    .on_field("username", "not_found")
}
/// A rejected statement (a duplicate, a missing role, a constraint) fails the request.
fn rejected(error: fn() -> Error) -> impl Fn(Error) -> Error {
    move |e| match e.code {
        "duplicate" => error()
            .on_field("username", "taken")
            .saying("This username or subject is already in use"),
        "storage" => error(),
        _ => e,
    }
}
fn last_admin(error: fn() -> Error, field: &'static str) -> Error {
    error()
        .on_field(field, "last_admin")
        .saying("The last administrator must stay an enabled administrator")
}

static INSERT_USER: Sql = Sql::new(
    "INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,\
     teams_json,enabled,password_change_required,revision,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11,$11)",
);
static UPDATE_USER: Sql = Sql::new(
    "UPDATE local_users SET username=$1,password_hash=$2,name=$3,email=$4,organization=$5,\
     teams_json=$6,enabled=$7,password_change_required=$8,revision=$9,updated_at=$10 \
     WHERE username=$11 AND subject=$12 AND revision=$13",
);
static BUMP_REVISION: Sql =
    Sql::new("UPDATE local_users SET revision=$1,updated_at=$2 WHERE subject=$3 AND revision=$4");
static DELETE_USER: Sql =
    Sql::new("DELETE FROM local_users WHERE username=$1 AND subject=$2 AND revision=$3");
static CLEAR_ASSIGNMENTS: Sql = Sql::new("DELETE FROM role_assignments WHERE subject=$1");
static INSERT_ASSIGNMENT: Sql =
    Sql::new("INSERT INTO role_assignments(subject,role,created_at) VALUES($1,$2,$3)");
static IS_ADMIN: Sql =
    Sql::new("SELECT role FROM role_assignments WHERE subject=$1 AND role='admin'");
static DELETE_LOCAL_SESSIONS: Sql = Sql::new(
    "DELETE FROM admin_sessions WHERE subject=$1 AND token_hash IN \
     (SELECT token_hash FROM admin_session_principals WHERE issuer='local')",
);
static DELETE_TOKENS: Sql =
    Sql::new("DELETE FROM local_tokens WHERE subject=$1 AND local_user_revision>=1");
static DELETE_MFA: Sql = Sql::new("DELETE FROM local_mfa WHERE subject=$1");
static DELETE_RECOVERY: Sql = Sql::new("DELETE FROM local_mfa_recovery_codes WHERE subject=$1");
static CREDENTIALS: Sql = Sql::new(
    "SELECT token_id,client_id,scopes_json,created_at,expires_at,revoked_at FROM local_tokens \
     WHERE subject=$1 AND token_kind='service' AND local_user_revision>=1 \
     ORDER BY created_at,token_id",
);
static INSERT_CREDENTIAL: Sql = Sql::new(
    "INSERT INTO local_tokens(token_hash,token_id,token_kind,subject,oidc_subject,principal_json,\
     client_id,audience,resource,scopes_json,local_user_revision,family_id,auth_time,expires_at,\
     created_at) VALUES($1,$2,'service',$3,'',$4,$5,$6,'',$7,$8,'',$9,$10,$9)",
);
static REVOKE_CREDENTIAL: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE subject=$2 AND token_kind='service' \
     AND token_id=$3 AND local_user_revision>=1 AND revoked_at IS NULL",
);

/// The user named `username`, locked, or `error` when there is none.
async fn target(tx: &mut Tx, username: &str, error: fn() -> Error) -> Result<LocalUserRow, Error> {
    let username = username.trim();
    if !safe_identity_segment(username, 128) {
        return Err(error());
    }
    local_users::read(tx, Key::Username(username), true)
        .await?
        .ok_or_else(error)
}
async fn service_target(tx: &mut Tx, username: &str) -> Result<LocalUserRow, Error> {
    let user = target(tx, username, service_identity_not_found).await?;
    if user.human() {
        return Err(service_identity_not_found());
    }
    Ok(user)
}
async fn replace_roles(
    tx: &mut Tx,
    canonical: &str,
    roles: &BTreeSet<&str>,
    now: i64,
    error: fn() -> Error,
) -> Result<(), Error> {
    tx.exec(&CLEAR_ASSIGNMENTS, &[canonical.into()]).await?;
    for role in roles {
        tx.exec(
            &INSERT_ASSIGNMENT,
            &[canonical.into(), (*role).into(), now.into()],
        )
        .await
        .map_err(rejected(error))?;
    }
    Ok(())
}
/// Fails with `error` when `user` holds the last administrator assignment.
async fn keep_an_admin(
    tx: &mut Tx,
    user: &LocalUserRow,
    error: fn() -> Error,
    field: &'static str,
) -> Result<(), Error> {
    let canonical = user.canonical();
    if tx
        .one(&IS_ADMIN, &[canonical.as_str().into()])
        .await?
        .is_some()
    {
        another_admin(tx, &canonical).await.map_err(|e| {
            if e.code == "assignment_failed" {
                last_admin(error, field)
            } else {
                e
            }
        })?;
    }
    Ok(())
}
fn kind(input: &AdminUserInput, current: Option<&str>) -> String {
    match (input.kind.as_str(), current) {
        ("", Some(current)) => current.to_owned(),
        ("", None) => "human".to_owned(),
        (kind, _) => kind.to_owned(),
    }
}

impl Control {
    /// The protected system identity (the indexing bot) cannot be changed by administrators.
    fn refuse_protected(&self, username: &str, error: fn() -> Error) -> Result<(), Error> {
        if self.protected_identity() == Some(username.trim()) {
            return Err(error()
                .on_field("username", "system")
                .saying("This system identity is managed by the Broker"));
        }
        Ok(())
    }
    /// Validates a user write before its password is hashed: the input and, for an
    /// update, that the user exists with the same subject and kind.
    pub async fn check_local_user_write(
        &self,
        username: Option<&str>,
        input: &AdminUserInput,
    ) -> Result<(), Error> {
        let Some(username) = username else {
            values(input, &kind(input, None), true, user_create_failed)?;
            return Ok(());
        };
        let mut tx = self.db().read(self.deadline()).await?;
        let current = local_users::read(&mut tx, Key::Username(username.trim()), false)
            .await?
            .filter(|_| safe_identity_segment(username.trim(), 128))
            .ok_or_else(user_update_failed)?;
        tx.commit().await?;
        let kind = kind(input, Some(current.kind_str()));
        let user = values(input, &kind, false, user_update_failed)?;
        if user.subject != current.subject || user.kind != current.kind_str() {
            return Err(user_update_failed());
        }
        Ok(())
    }

    /// Creates a local user; humans need the hash of their initial password.
    pub async fn create_local_user(
        &self,
        input: &AdminUserInput,
        password_hash: Option<&str>,
    ) -> Result<(), Error> {
        let kind = kind(input, None);
        let user = values(input, &kind, true, user_create_failed)?;
        let hash = match kind.as_str() {
            "human" => password_hash.ok_or_else(user_create_failed)?,
            _ => "",
        };
        let teams = serde_json::to_string(&user.teams).map_err(db::corrupt)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        let now = now()?;
        tx.exec(
            &INSERT_USER,
            &[
                user.username.into(),
                user.subject.into(),
                kind.as_str().into(),
                hash.into(),
                user.name.into(),
                user.email.into(),
                user.organization.into(),
                teams.into(),
                user.enabled.into(),
                (kind == "human").into(),
                now.into(),
            ],
        )
        .await
        .map_err(rejected(user_create_failed))?;
        let canonical = format!("local|{}", user.subject);
        replace_roles(&mut tx, &canonical, &user.roles, now, user_create_failed).await?;
        tx.commit().await
    }

    /// Updates a local user. A new password requires a change at next sign-in; every
    /// update revokes the user's tokens and pending logins.
    pub async fn update_local_user(
        &self,
        username: &str,
        input: &AdminUserInput,
        password_hash: Option<&str>,
    ) -> Result<(), Error> {
        let error = user_update_failed;
        self.refuse_protected(username, error)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        let current = target(&mut tx, username, error).await?;
        let kind = kind(input, Some(current.kind_str()));
        let user = values(input, &kind, false, error)?;
        if user.subject != current.subject || user.kind != current.kind_str() {
            return Err(error());
        }
        if !user.enabled || !user.roles.contains("admin") {
            let field = if user.enabled { "roles" } else { "enabled" };
            keep_an_admin(&mut tx, &current, error, field).await?;
        }
        let revision = current.revision.checked_add(1).ok_or_else(error)?;
        let teams = serde_json::to_string(&user.teams).map_err(db::corrupt)?;
        let hash = password_hash.unwrap_or(&current.password_hash);
        let change = current.human()
            && (current.password_change_required
                || input.password_change_required
                || password_hash.is_some());
        let now = now()?;
        let changed = tx
            .exec(
                &UPDATE_USER,
                &[
                    user.username.into(),
                    hash.into(),
                    user.name.into(),
                    user.email.into(),
                    user.organization.into(),
                    teams.into(),
                    user.enabled.into(),
                    change.into(),
                    revision.into(),
                    now.into(),
                    current.username.as_str().into(),
                    current.subject.as_str().into(),
                    current.revision.into(),
                ],
            )
            .await
            .map_err(rejected(error))?;
        if changed != 1 {
            return Err(error());
        }
        replace_roles(&mut tx, &current.canonical(), &user.roles, now, error).await?;
        invalidate_local_user(&mut tx, &current.subject, false, now).await?;
        tx.commit().await
    }

    /// Deletes a local user with their sessions, tokens, factors, assignments and AI provider
    /// keys.
    pub async fn delete_local_user(&self, username: &str) -> Result<(), Error> {
        let error = user_delete_failed;
        self.refuse_protected(username, error)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        let current = target(&mut tx, username, error).await?;
        keep_an_admin(&mut tx, &current, error, "username").await?;
        let subject = Value::from(current.subject.as_str());
        invalidate_local_user(&mut tx, &current.subject, false, now()?).await?;
        tx.exec(&DELETE_LOCAL_SESSIONS, std::slice::from_ref(&subject))
            .await?;
        tx.exec(&DELETE_TOKENS, std::slice::from_ref(&subject))
            .await?;
        tx.exec(&CLEAR_ASSIGNMENTS, &[current.canonical().into()])
            .await?;
        tx.exec(&DELETE_MFA, std::slice::from_ref(&subject)).await?;
        tx.exec(&DELETE_RECOVERY, std::slice::from_ref(&subject))
            .await?;
        let owner = self
            .digester()
            .oidc_subject(
                crate::local_bearer::LOCAL_ISSUER.as_bytes(),
                current.subject.as_bytes(),
            )
            .map_err(|_| error())?;
        tx.exec(&crate::ai_keys::DELETE_OWNED, &[owner.as_str().into()])
            .await?;
        let deleted = tx
            .exec(
                &DELETE_USER,
                &[
                    current.username.as_str().into(),
                    subject,
                    current.revision.into(),
                ],
            )
            .await
            .map_err(rejected(error))?;
        if deleted != 1 {
            return Err(error());
        }
        tx.commit().await
    }

    /// Removes a human's TOTP factor and recovery codes; they enrol again at next sign-in.
    pub async fn reset_local_mfa(&self, username: &str) -> Result<(), Error> {
        let error = mfa_reset_failed;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        let current = target(&mut tx, username, error).await?;
        if !current.human() {
            return Err(error());
        }
        let revision = current.revision.checked_add(1).ok_or_else(error)?;
        let now = now()?;
        let subject = Value::from(current.subject.as_str());
        tx.exec(&DELETE_MFA, std::slice::from_ref(&subject)).await?;
        tx.exec(&DELETE_RECOVERY, std::slice::from_ref(&subject))
            .await?;
        let changed = tx
            .exec(
                &BUMP_REVISION,
                &[
                    revision.into(),
                    now.into(),
                    subject,
                    current.revision.into(),
                ],
            )
            .await?;
        if changed != 1 {
            return Err(error());
        }
        invalidate_local_user(&mut tx, &current.subject, false, now).await?;
        tx.commit().await
    }

    /// The credentials of a service identity, oldest first.
    pub async fn service_credentials(
        &self,
        username: &str,
    ) -> Result<Vec<ServiceCredential>, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let user = local_users::read(&mut tx, Key::Username(username.trim()), false)
            .await?
            .filter(|user| !user.human() && safe_identity_segment(username.trim(), 128))
            .ok_or_else(service_identity_not_found)?;
        let rows = tx
            .all(&CREDENTIALS, &[user.subject.as_str().into()])
            .await?;
        tx.commit().await?;
        let error = credentials_read_failed;
        rows.into_iter()
            .map(|mut row| {
                let scopes: Vec<String> =
                    serde_json::from_str(row.text(2)?).map_err(|_| error())?;
                let created = row.int(3)?;
                let expires = row.int(4)?;
                let revoked = row.opt_int(5)?;
                let credential = ServiceCredential {
                    id: row.take_text(0)?,
                    client_id: row.take_text(1)?,
                    created_at: rfc3339(created).ok_or_else(error)?,
                    expires_at: rfc3339(expires).ok_or_else(error)?,
                    revoked_at: revoked
                        .map(|value| rfc3339(value).ok_or_else(error))
                        .transpose()?,
                    scopes,
                };
                let valid = valid_credential_id(&credential.id)
                    && safe_identity_segment(&credential.client_id, 128)
                    && credential
                        .scopes
                        .iter()
                        .all(|s| !s.is_empty() && s.trim() == s)
                    && credential.scopes.windows(2).all(|s| s[0] < s[1])
                    && expires > created;
                if valid { Ok(credential) } else { Err(error()) }
            })
            .collect()
    }

    /// Issues a bearer for a service identity: `gb_sc_…` for `audience`, valid for
    /// `expires_in` seconds (default: the lesser of `max_ttl` and 90 days).
    pub async fn issue_service_credential(
        &self,
        username: &str,
        input: &AdminServiceCredentialInput,
        audience: &str,
        max_ttl: Duration,
    ) -> Result<IssuedCredential, Error> {
        self.refuse_protected(username, credential_create_failed)?;
        let mut tx = self.db().write(self.deadline()).await?;
        let user = service_target(&mut tx, username).await?;
        if !user.enabled {
            return Err(credential_create_failed()
                .on_field("username", "disabled")
                .saying("Turn the service on before issuing a token"));
        }
        let client = match input.client_id.trim() {
            "" => user.username.as_str(),
            client => client,
        };
        if !safe_identity_segment(client, 128) {
            return Err(invalid_credential().on_field("client_id", "invalid"));
        }
        let out_of_range = || {
            invalid_credential()
                .on_field("expires_in", "out_of_range")
                .saying(format!(
                    "Tokens last between 1 hour and {} days",
                    max_ttl.as_secs() / 86400
                ))
        };
        let seconds = match input.expires_in {
            0 => max_ttl.as_secs().min(90 * 86400),
            seconds => u64::try_from(seconds).map_err(|_| out_of_range())?,
        };
        if seconds < 3600 || seconds > max_ttl.as_secs() {
            return Err(out_of_range());
        }
        let created = now()?;
        let expires = i64::try_from(seconds)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .and_then(|ttl| created.checked_add(ttl))
            .ok_or_else(invalid_credential)?;
        let expires_at = rfc3339(expires).ok_or_else(invalid_credential)?;
        let scopes: BTreeSet<String> = input
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let generation_failed = || {
            Error::internal(
                "credential_create_failed",
                "Could not create service credential",
            )
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|_| generation_failed())?;
        let token = Zeroizing::new(format!("gb_sc_{}", URL_SAFE_NO_PAD.encode(secret.as_ref())));
        let mut id = [0u8; 12];
        getrandom::fill(&mut id).map_err(|_| generation_failed())?;
        let id = URL_SAFE_NO_PAD.encode(id);
        let digest = self
            .digester()
            .token(TokenKind::ServiceCredential, token.as_bytes())
            .map_err(|_| generation_failed())?
            .to_sql_hex();
        let principal = serde_json::json!({"issuer":"local","subject":user.subject,
            "username":user.username,"auth_method":"service-credential",
            "local_user_revision":user.revision})
        .to_string();
        let scopes_json = serde_json::to_string(&scopes).map_err(db::corrupt)?;
        tx.exec(
            &INSERT_CREDENTIAL,
            &[
                digest.into(),
                id.as_str().into(),
                user.subject.as_str().into(),
                principal.into(),
                client.into(),
                audience.into(),
                scopes_json.into(),
                user.revision.into(),
                created.into(),
                expires.into(),
            ],
        )
        .await
        .map_err(rejected(credential_create_failed))?;
        tx.commit().await?;
        Ok(IssuedCredential {
            id,
            token,
            token_type: "Bearer",
            expires_at,
            scopes,
        })
    }

    pub async fn revoke_service_credential(&self, username: &str, id: &str) -> Result<(), Error> {
        let mut tx = self.db().write(self.deadline()).await?;
        let user = service_target(&mut tx, username).await?;
        if !valid_credential_id(id) {
            return Err(credential_revoke_failed());
        }
        let changed = tx
            .exec(
                &REVOKE_CREDENTIAL,
                &[now()?.into(), user.subject.as_str().into(), id.into()],
            )
            .await?;
        if changed != 1 {
            return Err(credential_revoke_failed());
        }
        tx.commit().await
    }
}
