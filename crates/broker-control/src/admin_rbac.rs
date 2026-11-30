//! Role definitions and role assignments.
use crate::{
    Control, SystemPermission,
    db::{Sql, Tx},
    error::Error,
    flow::now,
    identity::{safe_identity_segment, valid_identity_subject},
    local_users::lock_admin,
};
use broker_store::seeds::BuiltinRole;

fn invalid_role() -> Error {
    Error::invalid("invalid_role", "Invalid system role definition")
}
fn delete_failed() -> Error {
    Error::invalid("role_delete_failed", "Could not delete system role")
}
pub(crate) fn assignment_failed() -> Error {
    Error::invalid("assignment_failed", "System role assignment failed")
}

static INSERT_ROLE: Sql = Sql::with_mysql(
    "INSERT INTO roles(name,created_at) VALUES($1,$2) ON CONFLICT(name) DO NOTHING",
    "INSERT INTO roles(name,created_at) VALUES($1,$2) ON DUPLICATE KEY UPDATE name=VALUES(name)",
);
static LOCK_ROLE: Sql = Sql::new("SELECT name FROM roles WHERE name=$1 FOR UPDATE");
static CLEAR_PERMISSIONS: Sql = Sql::new("DELETE FROM role_permissions WHERE role=$1");
static INSERT_PERMISSION: Sql = Sql::new("INSERT INTO role_permissions(role,action) VALUES($1,$2)");
static DELETE_ROLE: Sql = Sql::new("DELETE FROM roles WHERE name=$1");
static ASSIGN: Sql = Sql::with_mysql(
    "INSERT INTO role_assignments(subject,role,created_at) VALUES($1,$2,$3) \
     ON CONFLICT(subject,role) DO NOTHING",
    "INSERT INTO role_assignments(subject,role,created_at) VALUES($1,$2,$3) \
     ON DUPLICATE KEY UPDATE role=VALUES(role)",
);
static ASSIGNED: Sql =
    Sql::new("SELECT role FROM role_assignments WHERE subject=$1 AND role=$2 FOR UPDATE");
static UNASSIGN: Sql = Sql::new("DELETE FROM role_assignments WHERE subject=$1 AND role=$2");
static OTHER_EXTERNAL_ADMIN: Sql = Sql::new(
    "SELECT subject FROM role_assignments WHERE role='admin' AND subject<>$1 \
     AND subject NOT LIKE 'local|%'",
);
static OTHER_LOCAL_ADMIN: Sql = Sql::with_mysql(
    "SELECT u.subject FROM role_assignments a JOIN local_users u ON a.subject='local|'||u.subject \
     WHERE a.role='admin' AND a.subject<>$1 AND u.enabled=1",
    "SELECT u.subject FROM role_assignments a JOIN local_users u \
     ON a.subject=CONCAT('local|',u.subject) WHERE a.role='admin' AND a.subject<>$1 AND u.enabled=1",
);

/// The stored actions of a role: built-in roles keep their official bundle.
pub(crate) fn role_actions(
    name: &str,
    permissions: &[SystemPermission],
) -> Result<Vec<&'static str>, Error> {
    let mut actions: Vec<&'static str> =
        match BuiltinRole::ALL.iter().find(|role| role.name() == name) {
            Some(builtin) => builtin.actions().iter().map(|a| a.as_str()).collect(),
            None => permissions.iter().map(|p| p.as_str()).collect(),
        };
    actions.sort_unstable();
    actions.dedup();
    if !safe_identity_segment(name, 128) || actions.is_empty() {
        return Err(invalid_role());
    }
    Ok(actions)
}

/// Creates `name` if needed and replaces its permissions.
pub(crate) async fn replace_role(tx: &mut Tx, name: &str, actions: &[&str]) -> Result<(), Error> {
    tx.exec(&INSERT_ROLE, &[name.into(), now()?.into()]).await?;
    tx.one(&LOCK_ROLE, &[name.into()])
        .await?
        .ok_or_else(invalid_role)?;
    tx.exec(&CLEAR_PERMISSIONS, &[name.into()]).await?;
    for action in actions {
        tx.exec(&INSERT_PERMISSION, &[name.into(), (*action).into()])
            .await?;
    }
    Ok(())
}

/// Fails unless an administrator other than `subject` remains: an assigned upstream
/// subject, or an enabled local user.
pub(crate) async fn another_admin(tx: &mut Tx, subject: &str) -> Result<(), Error> {
    if tx
        .one(&OTHER_EXTERNAL_ADMIN, &[subject.into()])
        .await?
        .is_some()
    {
        return Ok(());
    }
    match tx.one(&OTHER_LOCAL_ADMIN, &[subject.into()]).await? {
        Some(row) if valid_identity_subject(row.text(0)?, 512) => Ok(()),
        Some(_) => Err(crate::db::corrupt(())),
        None => Err(assignment_failed()
            .on_field("subject", "last_admin")
            .saying("The last administrator cannot lose the admin role")),
    }
}

fn assignment<'a>(subject: &'a str, role: &'a str) -> Result<(&'a str, &'a str), Error> {
    let subject = subject.trim();
    let role = role.trim();
    if subject.is_empty() || subject.chars().count() > 512 || subject.chars().any(char::is_control)
    {
        return Err(assignment_failed().on_field("subject", "invalid"));
    }
    if !safe_identity_segment(role, 128) {
        return Err(assignment_failed().on_field("role", "invalid"));
    }
    Ok((subject, role))
}

impl Control {
    /// Defines a custom role with exactly `permissions`. The built-in roles are fixed.
    pub async fn set_role(&self, name: &str, permissions: &[String]) -> Result<(), Error> {
        let name = name.trim();
        if matches!(name, "admin" | "user") {
            return Err(invalid_role().on_field("name", "builtin"));
        }
        if !safe_identity_segment(name, 128) {
            return Err(invalid_role().on_field("name", "invalid"));
        }
        if permissions.is_empty() {
            return Err(invalid_role().on_field("permissions", "required"));
        }
        let permissions = permissions
            .iter()
            .map(|p| {
                SystemPermission::stored(p)
                    .ok_or_else(|| invalid_role().on_field("permissions", "invalid"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let actions = role_actions(name, &permissions)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        replace_role(&mut tx, name, &actions).await?;
        tx.commit().await
    }
    pub async fn delete_role(&self, name: &str) -> Result<(), Error> {
        let name = name.trim();
        if matches!(name, "admin" | "user") {
            return Err(delete_failed().on_field("name", "builtin"));
        }
        if !safe_identity_segment(name, 128) {
            return Err(delete_failed().on_field("name", "invalid"));
        }
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        if tx.exec(&DELETE_ROLE, &[name.into()]).await? != 1 {
            return Err(delete_failed().on_field("name", "not_found"));
        }
        tx.commit().await
    }
    pub async fn assign_role(&self, subject: &str, role: &str) -> Result<(), Error> {
        let (subject, role) = assignment(subject, role)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        tx.one(&LOCK_ROLE, &[role.into()])
            .await?
            .ok_or_else(|| assignment_failed().on_field("role", "not_found"))?;
        tx.exec(&ASSIGN, &[subject.into(), role.into(), now()?.into()])
            .await?;
        tx.commit().await
    }
    /// Removes an assignment; the last administrator cannot lose `admin`.
    pub async fn revoke_role(&self, subject: &str, role: &str) -> Result<(), Error> {
        let (subject, role) = assignment(subject, role)?;
        let mut tx = self.db().write(self.deadline()).await?;
        lock_admin(&mut tx).await?;
        if tx
            .one(&ASSIGNED, &[subject.into(), role.into()])
            .await?
            .is_some()
        {
            if role == "admin" {
                another_admin(&mut tx, subject).await?;
            }
            tx.exec(&UNASSIGN, &[subject.into(), role.into()]).await?;
        }
        tx.commit().await
    }
}
