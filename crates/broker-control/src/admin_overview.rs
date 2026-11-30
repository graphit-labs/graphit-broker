//! Counts and recent changes for the platform status page, from rows the Broker already keeps.
//! There is no audit log: "recent changes" are the newest creation and update timestamps.
use crate::{
    Control,
    admin_read::rfc3339,
    db::{self, Sql},
    error::Error,
    local_users, resource_grants,
};

static ASSIGNMENTS: Sql = Sql::new("SELECT subject,role,created_at FROM role_assignments");
static INSTANCES: Sql = Sql::new("SELECT COUNT(*) FROM broker_instances");

/// One recent change: what kind of record, which one, and when.
pub struct OverviewChange {
    /// `grant`, `person`, `service` or `admin`.
    pub kind: &'static str,
    /// The grant id, the username, or the assigned subject.
    pub subject: String,
    /// The grant name, the person's name, or the assigned role.
    pub label: String,
    /// RFC 3339.
    pub at: String,
}
pub struct Overview {
    pub people: usize,
    pub services: usize,
    pub admins: usize,
    pub grants: usize,
    pub instances: i64,
    /// Distinct project ids that grants name.
    pub granted_projects: usize,
    /// Newest first, at most ten.
    pub recent: Vec<OverviewChange>,
}

impl Control {
    /// Counts of people, services, administrators, grants and live instances, plus the newest
    /// changes. One read transaction, so it also proves the database answers.
    pub async fn admin_overview(&self) -> Result<Overview, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let users = tx.all(&local_users::ALL, &[]).await?;
        let assignments = tx.all(&ASSIGNMENTS, &[]).await?;
        let instances = tx
            .one(&INSTANCES, &[])
            .await?
            .ok_or_else(|| db::corrupt(()))?
            .int(0)?;
        let snapshot = resource_grants::read(&mut tx).await?;
        tx.commit().await?;
        let mut changes: Vec<(i64, OverviewChange)> = Vec::new();
        let (mut people, mut services) = (0, 0);
        for row in users {
            let user = local_users::decode(row)?;
            let kind = if user.human() {
                people += 1;
                "person"
            } else {
                services += 1;
                "service"
            };
            changes.push((
                user.updated_at,
                OverviewChange {
                    kind,
                    label: user.name.clone(),
                    subject: user.username,
                    at: String::new(),
                },
            ));
        }
        let mut admins = 0;
        for mut row in assignments {
            let at = row.int(2)?;
            let role = row.take_text(1)?;
            admins += usize::from(role == "admin");
            changes.push((
                at,
                OverviewChange {
                    kind: "admin",
                    subject: row.take_text(0)?,
                    label: role,
                    at: String::new(),
                },
            ));
        }
        for rule in snapshot.rules() {
            changes.push((
                rule.updated_at().as_i64(),
                OverviewChange {
                    kind: "grant",
                    subject: rule.id().to_owned(),
                    label: rule.name().to_owned(),
                    at: String::new(),
                },
            ));
        }
        changes.sort_by_key(|change| std::cmp::Reverse(change.0));
        let recent = changes
            .into_iter()
            .take(10)
            .map(|(micros, mut change)| {
                change.at = rfc3339(micros).ok_or_else(|| db::corrupt(()))?;
                Ok(change)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let granted_projects = snapshot
            .rules()
            .iter()
            .flat_map(|r| r.projects())
            .map(|p| p.trim())
            .filter(|p| *p != "*")
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        Ok(Overview {
            people,
            services,
            admins,
            grants: snapshot.rules().len(),
            instances,
            granted_projects,
            recent,
        })
    }
}
