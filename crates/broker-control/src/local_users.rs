//! Reading local users and their current roles and permissions.
use crate::{
    LocalIdentityKind, SystemPermission,
    db::{self, Row, Sql, Tx, Value},
    error::Error,
    identity::{safe_identity_segment, valid_identity_subject},
    local_bearer::normalize,
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// One `local_users` row, decoded and checked.
pub(crate) struct LocalUserRow {
    pub(crate) username: String,
    pub(crate) subject: String,
    pub(crate) kind: LocalIdentityKind,
    pub(crate) password_hash: Zeroizing<String>,
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) organization: String,
    pub(crate) teams: Vec<String>,
    pub(crate) enabled: bool,
    pub(crate) password_change_required: bool,
    pub(crate) revision: i64,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
}
broker_security::redacted!(LocalUserRow);
impl LocalUserRow {
    pub(crate) fn human(&self) -> bool {
        self.kind == LocalIdentityKind::Human
    }
    /// An enabled human with no pending password change can sign in to administration.
    pub(crate) fn can_sign_in(&self) -> bool {
        self.enabled && self.human() && !self.password_change_required
    }
    pub(crate) fn kind_str(&self) -> &'static str {
        match self.kind {
            LocalIdentityKind::Human => "human",
            LocalIdentityKind::Service => "service",
        }
    }
    /// The subject role assignments and grants use: `local|subject`.
    pub(crate) fn canonical(&self) -> String {
        format!("local|{}", self.subject)
    }
}

macro_rules! user_select {
    ($where:literal) => {
        concat!(
            "SELECT username,subject,identity_kind,password_hash,name,email,organization,",
            "teams_json,enabled,password_change_required,revision,created_at,updated_at ",
            "FROM local_users ",
            $where
        )
    };
}
static BY_USERNAME: Sql = Sql::new(user_select!("WHERE username=$1"));
static BY_USERNAME_LOCKED: Sql = Sql::new(user_select!("WHERE username=$1 FOR UPDATE"));
static BY_SUBJECT: Sql = Sql::new(user_select!("WHERE subject=$1"));
static BY_SUBJECT_LOCKED: Sql = Sql::new(user_select!("WHERE subject=$1 FOR UPDATE"));
pub(crate) static ALL: Sql = Sql::new(user_select!("ORDER BY username"));

/// Which user to read and whether to lock its row for the rest of the transaction.
pub(crate) enum Key<'a> {
    Username(&'a str),
    Subject(&'a str),
}
pub(crate) async fn read(
    tx: &mut Tx,
    key: Key<'_>,
    lock: bool,
) -> Result<Option<LocalUserRow>, Error> {
    let (sql, value) = match (key, lock) {
        (Key::Username(v), false) => (&BY_USERNAME, v),
        (Key::Username(v), true) => (&BY_USERNAME_LOCKED, v),
        (Key::Subject(v), false) => (&BY_SUBJECT, v),
        (Key::Subject(v), true) => (&BY_SUBJECT_LOCKED, v),
    };
    tx.one(sql, &[value.into()]).await?.map(decode).transpose()
}

pub(crate) fn decode(mut row: Row) -> Result<LocalUserRow, Error> {
    let flag = |row: &Row, index| match row.int(index)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(db::corrupt(())),
    };
    let kind = match row.text(2)? {
        "human" => LocalIdentityKind::Human,
        "service" => LocalIdentityKind::Service,
        _ => return Err(db::corrupt(())),
    };
    let mut teams: Vec<String> = serde_json::from_str(row.text(7)?).map_err(db::corrupt)?;
    normalize(&mut teams);
    let user = LocalUserRow {
        username: row.take_text(0)?,
        subject: row.take_text(1)?,
        kind,
        password_hash: Zeroizing::new(row.take_text(3)?),
        name: row.take_text(4)?,
        email: row.take_text(5)?,
        organization: row.take_text(6)?,
        teams,
        enabled: flag(&row, 8)?,
        password_change_required: flag(&row, 9)?,
        revision: row.int(10)?,
        created_at: row.int(11)?,
        updated_at: row.int(12)?,
    };
    if !safe_identity_segment(&user.username, 128)
        || !valid_identity_subject(&user.subject, 512)
        || user.revision < 1
        || (!user.human() && (!user.password_hash.is_empty() || user.password_change_required))
    {
        return Err(db::corrupt(()));
    }
    Ok(user)
}

static ASSIGNED: Sql = Sql::new("SELECT role FROM role_assignments WHERE subject=$1");
static PERMISSIONS: Sql = Sql::new("SELECT role,action FROM role_permissions");
/// Locks the built-in `admin` role: every writer that could remove the last administrator
/// takes it first, so those writers run one at a time.
pub(crate) static LOCK_ADMIN: Sql =
    Sql::new("SELECT name FROM roles WHERE name='admin' FOR UPDATE");

pub(crate) async fn lock_admin(tx: &mut Tx) -> Result<(), Error> {
    tx.one(&LOCK_ADMIN, &[])
        .await?
        .map(|_| ())
        .ok_or_else(|| db::corrupt(()))
}

/// The roles `subject` holds (always including `user`), or `claimed` roles when an upstream
/// provider asserts them, with the permissions those roles grant, both sorted.
pub(crate) async fn roles(
    tx: &mut Tx,
    subject: &str,
    claimed: Option<&[String]>,
) -> Result<(Vec<String>, Vec<SystemPermission>), Error> {
    let mut roles = BTreeSet::from(["user".to_owned()]);
    match claimed {
        Some(claimed) => roles.extend(claimed.iter().cloned()),
        None => {
            for row in tx.all(&ASSIGNED, &[Value::from(subject)]).await? {
                let role = row.text(0)?;
                if !safe_identity_segment(role, 128) {
                    return Err(db::corrupt(()));
                }
                roles.insert(role.to_owned());
            }
        }
    }
    let mut permissions = Vec::new();
    for row in tx.all(&PERMISSIONS, &[]).await? {
        if !roles.contains(row.text(0)?) {
            continue;
        }
        let permission = SystemPermission::stored(row.text(1)?).ok_or_else(|| db::corrupt(()))?;
        if !permissions.contains(&permission) {
            permissions.push(permission);
        }
    }
    permissions.sort_unstable_by_key(|p| p.as_str());
    Ok((roles.into_iter().collect(), permissions))
}
