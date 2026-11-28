//! Administrative read documents, assembled in Rust from plain rows.
use crate::{
    AdminSession, Control, ResourceGrantSnapshot, SystemAction, SystemPermission,
    db::{self, Sql},
    error::Error,
    identity::safe_identity_segment,
    local_users, resource_grants,
    resource_policy::{Policy, Who},
};
use axum::http::StatusCode;
use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

/// A UTC RFC 3339 timestamp, or None outside years 0..=9999.
pub(crate) fn rfc3339(micros: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_micros(micros)
        .filter(|v| micros >= 0 && v.year() <= 9999)
        .map(|v| v.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminReadKind {
    Projects,
    Roles,
    Assignments,
    Users,
    Principals,
    Grants,
    Configuration,
}
impl AdminReadKind {
    /// The permission this read requires.
    pub const fn permission(self) -> SystemPermission {
        SystemPermission::Action(match self {
            Self::Projects => SystemAction::ProjectsRead,
            Self::Roles | Self::Assignments => SystemAction::RolesRead,
            Self::Users => SystemAction::UsersRead,
            Self::Principals | Self::Grants => SystemAction::GrantsRead,
            Self::Configuration => SystemAction::ConfigurationRead,
        })
    }
    pub const fn error_code(self) -> &'static str {
        match self {
            Self::Projects => "projects_read_failed",
            Self::Roles => "roles_read_failed",
            Self::Assignments => "assignments_read_failed",
            Self::Users => "users_read_failed",
            Self::Principals => "principals_read_failed",
            Self::Grants => "grants_read_failed",
            Self::Configuration => "configuration_encode_failed",
        }
    }
    /// The document could not be read or does not fit the response limit.
    pub fn failed(self) -> Error {
        let error = Error::internal(self.error_code(), "Administrative projection unavailable");
        match self {
            Self::Projects => error.with_status(StatusCode::SERVICE_UNAVAILABLE),
            _ => error,
        }
    }
}
/// One read; deployment text is passed through as data.
pub enum AdminReadRequest<'a> {
    Projects { provider_command: &'a str },
    Roles,
    Assignments,
    Users,
    Principals,
    Grants,
    Configuration { yaml: &'a str },
}
impl AdminReadRequest<'_> {
    pub const fn kind(&self) -> AdminReadKind {
        match self {
            Self::Projects { .. } => AdminReadKind::Projects,
            Self::Roles => AdminReadKind::Roles,
            Self::Assignments => AdminReadKind::Assignments,
            Self::Users => AdminReadKind::Users,
            Self::Principals => AdminReadKind::Principals,
            Self::Grants => AdminReadKind::Grants,
            Self::Configuration { .. } => AdminReadKind::Configuration,
        }
    }
}
/// A read document, with the grants revision for reads that have one (sent as an ETag).
pub struct AdminDocument {
    pub body: Vec<u8>,
    pub revision: Option<i64>,
}
broker_security::redacted!(AdminDocument);

static ROLES: Sql = Sql::new("SELECT name FROM roles");
static PERMISSIONS: Sql = Sql::new("SELECT role,action FROM role_permissions");
static ASSIGNMENTS: Sql = Sql::new("SELECT subject,role,created_at FROM role_assignments");
static MFA: Sql = Sql::new("SELECT subject FROM local_mfa");

#[derive(Serialize)]
struct RoleWire {
    name: String,
    permissions: Vec<String>,
}
#[derive(Serialize)]
struct AssignmentWire {
    subject: String,
    role: String,
    created_at: String,
}
#[derive(Serialize)]
struct UserWire {
    username: String,
    subject: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    email: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    organization: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    teams: Vec<String>,
    roles: Vec<String>,
    enabled: bool,
    password_change_required: bool,
    mfa_enabled: bool,
    revision: i64,
    created_at: String,
    updated_at: String,
}
#[derive(Serialize)]
struct Hint {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    organization: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    teams: Vec<String>,
}
#[derive(Serialize)]
struct GrantWire<'a> {
    id: &'a str,
    name: &'a str,
    access: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    principal: &'a str,
    capabilities: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    projects: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    s3_operations: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    s3_prefixes: &'a [String],
    #[serde(skip_serializing_if = "str::is_empty")]
    s3_route: &'a str,
}

/// Serializes `value` into at most `limit` bytes.
pub(crate) fn encode(value: &impl Serialize, limit: usize) -> Option<Vec<u8>> {
    struct Capped {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for Capped {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Capped {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut out, value).ok()?;
    Some(out.bytes)
}

/// The grants document: `{v, revision, updated_at, rules}`.
pub fn grants_document(
    snapshot: &ResourceGrantSnapshot,
    limit: usize,
) -> Result<AdminDocument, Error> {
    let kind = AdminReadKind::Grants;
    let rules: Vec<_> = snapshot
        .rules()
        .iter()
        .map(|r| GrantWire {
            id: r.id(),
            name: r.name(),
            access: r.access_kind(),
            principal: r.principal(),
            capabilities: r.capabilities(),
            projects: r.projects(),
            s3_operations: r.s3_operations(),
            s3_prefixes: r.s3_prefixes(),
            s3_route: r.s3_route(),
        })
        .collect();
    let updated = rfc3339(snapshot.updated_at().as_i64()).ok_or_else(|| kind.failed())?;
    let value = serde_json::json!({"v":1,"revision":snapshot.revision(),"updated_at":updated,"rules":rules});
    Ok(AdminDocument {
        body: encode(&value, limit).ok_or_else(|| kind.failed())?,
        revision: Some(snapshot.revision()),
    })
}

impl Control {
    /// Reads one administrative document of at most `limit` bytes. The caller must already
    /// have authorized `request.kind().permission()`.
    pub async fn admin_read(
        &self,
        request: AdminReadRequest<'_>,
        session: &AdminSession,
        limit: usize,
    ) -> Result<AdminDocument, Error> {
        let kind = request.kind();
        let failed = |error: Error| match error.code {
            "corrupt_row" => kind.failed(),
            _ => error,
        };
        let value = match request {
            AdminReadRequest::Configuration { yaml } => {
                serde_json::json!({"source":"deployment","restart_required":true,"yaml":yaml})
            }
            AdminReadRequest::Grants => {
                let snapshot = self.read_grants().await.map_err(failed)?;
                return grants_document(&snapshot, limit);
            }
            AdminReadRequest::Projects { provider_command } => {
                let snapshot = self.read_grants().await.map_err(failed)?;
                return projects_document(&snapshot, provider_command, session, limit);
            }
            AdminReadRequest::Roles => self.roles_document().await.map_err(failed)?,
            AdminReadRequest::Assignments => self.assignments_document().await.map_err(failed)?,
            AdminReadRequest::Users | AdminReadRequest::Principals => {
                let users = self.users_document().await.map_err(failed)?;
                if kind == AdminReadKind::Users {
                    serde_json::json!({"users":users})
                } else {
                    let mut hints = vec![
                        Hint {
                            kind: "anonymous",
                            id: "anonymous".into(),
                            username: String::new(),
                            organization: String::new(),
                            teams: Vec::new(),
                        },
                        Hint {
                            kind: "authenticated",
                            id: "authenticated".into(),
                            username: String::new(),
                            organization: String::new(),
                            teams: Vec::new(),
                        },
                    ];
                    hints.extend(users.into_iter().map(|u| Hint {
                        kind: "local",
                        id: u.subject,
                        username: u.username,
                        organization: u.organization,
                        teams: u.teams,
                    }));
                    serde_json::json!({"principals":hints})
                }
            }
        };
        Ok(AdminDocument {
            body: encode(&value, limit).ok_or_else(|| kind.failed())?,
            revision: None,
        })
    }

    async fn read_grants(&self) -> Result<ResourceGrantSnapshot, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let snapshot = resource_grants::read(&mut tx).await?;
        tx.commit().await?;
        Ok(snapshot)
    }

    async fn roles_document(&self) -> Result<serde_json::Value, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let names = tx.all(&ROLES, &[]).await?;
        let permissions = tx.all(&PERMISSIONS, &[]).await?;
        tx.commit().await?;
        let mut roles = BTreeMap::<String, BTreeSet<String>>::new();
        for mut row in names {
            let name = row.take_text(0)?;
            if !safe_identity_segment(&name, 128) {
                return Err(db::corrupt(()));
            }
            roles.insert(name, BTreeSet::new());
        }
        for mut row in permissions {
            let action = row.take_text(1)?;
            SystemPermission::stored(&action).ok_or_else(|| db::corrupt(()))?;
            roles
                .get_mut(row.text(0)?)
                .ok_or_else(|| db::corrupt(()))?
                .insert(action);
        }
        let roles: Vec<_> = roles
            .into_iter()
            .map(|(name, permissions)| RoleWire {
                name,
                permissions: permissions.into_iter().collect(),
            })
            .collect();
        let actions: Vec<_> = broker_store::seeds::ADMIN_ACTIONS
            .iter()
            .map(|a| a.as_str())
            .collect();
        Ok(serde_json::json!({"roles":roles,"actions":actions}))
    }

    async fn assignments_document(&self) -> Result<serde_json::Value, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let rows = tx.all(&ASSIGNMENTS, &[]).await?;
        tx.commit().await?;
        let mut assignments = rows
            .into_iter()
            .map(|mut row| {
                let wire = AssignmentWire {
                    created_at: rfc3339(row.int(2)?).ok_or_else(|| db::corrupt(()))?,
                    subject: row.take_text(0)?,
                    role: row.take_text(1)?,
                };
                if wire.subject.is_empty()
                    || wire.subject.chars().count() > 512
                    || !safe_identity_segment(&wire.role, 128)
                {
                    return Err(db::corrupt(()));
                }
                Ok(wire)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        assignments.sort_by(|a, b| (&a.subject, &a.role).cmp(&(&b.subject, &b.role)));
        Ok(serde_json::json!({"bootstrap_only":assignments.is_empty(),"assignments":assignments}))
    }

    async fn users_document(&self) -> Result<Vec<UserWire>, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let users = tx.all(&local_users::ALL, &[]).await?;
        let assignments = tx.all(&ASSIGNMENTS, &[]).await?;
        let factors = tx.all(&MFA, &[]).await?;
        tx.commit().await?;
        let mut roles = BTreeMap::<String, BTreeSet<String>>::new();
        for mut row in assignments {
            let role = row.take_text(1)?;
            roles.entry(row.take_text(0)?).or_default().insert(role);
        }
        let factors = factors
            .into_iter()
            .map(|mut row| row.take_text(0))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let mut users = users
            .into_iter()
            .map(|row| {
                let user = local_users::decode(row)?;
                let mut held = roles.remove(&user.canonical()).unwrap_or_default();
                held.insert("user".into());
                Ok(UserWire {
                    kind: user.kind_str(),
                    mfa_enabled: factors.contains(&user.subject),
                    roles: held.into_iter().collect(),
                    enabled: user.enabled,
                    password_change_required: user.password_change_required,
                    revision: user.revision,
                    created_at: rfc3339(user.created_at).ok_or_else(|| db::corrupt(()))?,
                    updated_at: rfc3339(user.updated_at).ok_or_else(|| db::corrupt(()))?,
                    username: user.username,
                    subject: user.subject,
                    name: user.name,
                    email: user.email,
                    organization: user.organization,
                    teams: user.teams,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }
}

/// The projects the caller can discover through Hub grants, with their capabilities.
fn projects_document(
    snapshot: &ResourceGrantSnapshot,
    provider_command: &str,
    session: &AdminSession,
    limit: usize,
) -> Result<AdminDocument, Error> {
    let kind = AdminReadKind::Projects;
    let policy = Policy::compile(snapshot);
    let who = Who {
        issuer: &session.issuer,
        subject: &session.subject,
        username: Some(&session.username),
        organization: Some(&session.organization),
        teams: &session.teams,
    };
    let indices: Vec<usize> = policy
        .hub_matches(Some(who))
        .map_err(|_| kind.failed())?
        .map(|(index, _)| index)
        .collect();
    let mut all = false;
    let mut projects = BTreeMap::<&str, BTreeSet<&str>>::new();
    for index in indices {
        let rule = &snapshot.rules()[index];
        all |= rule.projects().is_empty();
        for project in rule.projects() {
            let project = project.trim();
            if project == "*" {
                all = true;
                continue;
            }
            projects
                .entry(project)
                .or_default()
                .extend(rule.capabilities().iter().map(String::as_str));
            // A compact rule can expand projects × capabilities; stop once over the limit.
            if projects.len() > limit {
                return Err(kind.failed());
            }
        }
    }
    let projects: Vec<_> = projects
        .into_iter()
        .map(|(id, capabilities)| serde_json::json!({"id":id,"capabilities":capabilities}))
        .collect();
    let value = serde_json::json!({"projects":projects,"all_projects":all,
        "authorization_revision":snapshot.revision(),"provider_command":provider_command});
    Ok(AdminDocument {
        body: encode(&value, limit).ok_or_else(|| kind.failed())?,
        revision: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_and_capped_encoding() {
        assert_eq!(rfc3339(0).unwrap(), "1970-01-01T00:00:00Z");
        assert!(rfc3339(-1).is_none());
        assert_eq!(encode(&"abc", 5).unwrap(), b"\"abc\"");
        assert!(encode(&"abcd", 5).is_none());
        assert_eq!(
            AdminReadKind::Projects.failed().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(AdminReadKind::Roles.failed().code, "roles_read_failed");
    }
}
