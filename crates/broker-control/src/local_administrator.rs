//! Creating the first local administrator from the command line.
use crate::{Control, db::Sql, error::Error, flow::now, local_users::lock_admin};
use broker_security::LocalPasswordHasher;

/// Whether `password` meets the password policy for a new local user.
pub fn validate_initial_administrator_password(password: &str) -> Result<(), Error> {
    if crate::admin_users::validation::valid_new_password(password) {
        Ok(())
    } else {
        Err(Error::invalid(
            "invalid_password",
            "the password does not meet the password policy",
        ))
    }
}

/// Service identities (the indexing bot) do not count: they never sign in.
static ANY_USER: Sql =
    Sql::new("SELECT username FROM local_users WHERE identity_kind='human' LIMIT 1");
static INSERT_ADMIN: Sql = Sql::new(
    "INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,\
     teams_json,enabled,password_change_required,revision,created_at,updated_at) \
     VALUES('admin','admin','human',$1,'','','','[]',1,1,1,$2,$2)",
);
static ASSIGN_ADMIN: Sql = Sql::with_mysql(
    "INSERT INTO role_assignments(subject,role,created_at) VALUES('local|admin','admin',$1) \
     ON CONFLICT(subject,role) DO NOTHING",
    "INSERT INTO role_assignments(subject,role,created_at) VALUES('local|admin','admin',$1) \
     ON DUPLICATE KEY UPDATE role=VALUES(role)",
);

impl Control {
    /// Creates the user `admin` with this password hash, the `admin` role and a password
    /// change due at first sign-in. Fails with `already_initialized` once any local user
    /// exists. No session or token is issued.
    pub async fn bootstrap_local_administrator(&self, password_hash: &str) -> Result<(), Error> {
        LocalPasswordHasher::validate_hash(password_hash)
            .map_err(|_| Error::invalid("invalid_password_hash", "invalid password hash"))?;
        let mut tx = self.db().write(self.deadline()).await?;
        // Serialize with every administrative user writer.
        lock_admin(&mut tx).await?;
        if tx.one(&ANY_USER, &[]).await?.is_some() {
            return Err(Error::conflict(
                "already_initialized",
                "the local user catalog is already initialized",
            ));
        }
        let now = now()?;
        tx.exec(&INSERT_ADMIN, &[password_hash.into(), now.into()])
            .await?;
        tx.exec(&ASSIGN_ADMIN, &[now.into()]).await?;
        tx.commit().await
    }
}
