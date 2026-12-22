//! Usage the Graphit installations signed in to this Broker report: hourly event counts, each
//! installation and the project versions it serves.
//!
//! What is kept is the usage settings' choice, passed in as a [`UsagePolicy`]: a category the
//! settings leave out is dropped, and people are named only when the settings say so. A
//! person is stored as a key (a SHA-256 of their issuer and subject) with their name in
//! `usage_people`; a person's own installation is always counted as them, while a service
//! credential (a shared Graphit server) names the person each count is for.
use crate::{
    Control, Error, Principal,
    admin_read::rfc3339,
    db::Sql,
    flow::now,
    instance_registry::{canonical_instance_id, canonical_project_id, canonical_version},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The event categories: installations and their daemon, projects and indexing, MCP tool
/// calls, and the web UI with Live search.
pub const USAGE_CATEGORIES: [&str; 4] = ["installation", "project", "mcp", "web"];
/// The most counts one report may carry.
pub const USAGE_MAX_COUNTS: usize = 5000;
/// The most project versions one report may list.
pub const USAGE_MAX_PROJECTS: usize = 2000;
/// How long a counted batch id is remembered, so a resent batch is not counted again.
const BATCH_MEMORY_MICROS: i64 = 7 * 24 * 3600 * 1_000_000;
const HOUR_MICROS: i64 = 3600 * 1_000_000;
const DAY_MICROS: i64 = 24 * HOUR_MICROS;

/// What the usage settings keep.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsagePolicy {
    pub categories: Vec<String>,
    /// Counts name the person they are for; otherwise they are anonymous.
    pub people: bool,
    /// Counts older than this many days are deleted.
    pub retention_days: u32,
}
impl UsagePolicy {
    fn keeps(&self, category: &str) -> bool {
        self.categories.iter().any(|c| c == category)
    }
}

/// The installation a report comes from.
pub struct UsageInstallation {
    pub id: String,
    /// `local` (a person's own) or `server` (a shared Graphit server).
    pub kind: String,
    pub graphit_version: String,
    pub os: String,
    pub arch: String,
    /// When its daemon started, in microseconds.
    pub started_at: Option<i64>,
}
/// A project version the installation serves.
pub struct UsageProject {
    pub id: String,
    pub version: String,
    pub name: String,
}
/// The person a shared server's count is for.
pub struct UsagePerson {
    pub issuer: String,
    pub subject: String,
    pub name: String,
}
/// One event counted over one hour.
pub struct UsageCount {
    /// The hour's start, in Unix seconds.
    pub hour: i64,
    pub category: String,
    pub event: String,
    /// The tool or agent, or empty.
    pub detail: String,
    /// `ok`, `error` or `cancelled`.
    pub outcome: String,
    /// Empty outside a project.
    pub project_id: String,
    pub version: String,
    pub person: Option<UsagePerson>,
    pub count: i64,
}
/// One report from one installation.
pub struct UsageReport {
    /// A ULID the installation picks; sending it again counts nothing.
    pub batch: String,
    pub installation: UsageInstallation,
    pub projects: Vec<UsageProject>,
    pub counts: Vec<UsageCount>,
}

/// What the dashboard shows for the last `days` days.
#[derive(serde::Serialize)]
pub struct UsageSummary {
    pub days: u32,
    pub since: String,
    pub totals: UsageTotals,
    /// Events per day and category, oldest first.
    pub daily: Vec<UsageDay>,
    pub installations: Vec<UsageInstallationView>,
    pub projects: Vec<UsageProjectView>,
    pub people: Vec<UsagePersonView>,
    /// The most counted events.
    pub events: Vec<UsageEventView>,
}
#[derive(serde::Serialize)]
pub struct UsageTotals {
    pub installations: i64,
    /// Installations heard from in the last 7 days.
    pub active_installations: i64,
    pub projects: i64,
    pub people: i64,
    pub events: i64,
}
#[derive(serde::Serialize)]
pub struct UsageDay {
    pub day: String,
    pub categories: BTreeMap<String, i64>,
}
#[derive(serde::Serialize)]
pub struct UsageInstallationView {
    pub id: String,
    pub kind: String,
    pub graphit_version: String,
    pub os: String,
    pub arch: String,
    pub person: Option<String>,
    pub started_at: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub projects: i64,
    pub events: i64,
}
#[derive(serde::Serialize)]
pub struct UsageProjectView {
    pub id: String,
    pub name: String,
    pub versions: Vec<String>,
    pub installations: i64,
    pub last_seen: String,
    /// Events per category over the period.
    pub events: BTreeMap<String, i64>,
    pub index_runs: i64,
    pub index_failures: i64,
}
#[derive(serde::Serialize)]
pub struct UsagePersonView {
    pub person: String,
    pub name: String,
    pub subject: String,
    pub last_seen: String,
    pub events: BTreeMap<String, i64>,
}
#[derive(serde::Serialize)]
pub struct UsageEventView {
    pub category: String,
    pub event: String,
    pub detail: String,
    pub outcome: String,
    pub count: i64,
}

static BATCH_SEEN: Sql =
    Sql::new("SELECT 1 FROM usage_batches WHERE installation_id=$1 AND batch_id=$2");
static BATCH_INSERT: Sql =
    Sql::new("INSERT INTO usage_batches(installation_id,batch_id,received_at) VALUES($1,$2,$3)");
static BATCH_PRUNE: Sql = Sql::new("DELETE FROM usage_batches WHERE received_at<$1");
static COUNTS_PRUNE: Sql = Sql::new("DELETE FROM usage_counts WHERE hour<$1");
static INSTALLATION_UPSERT: Sql = Sql::with_mysql(
    "INSERT INTO usage_installations(installation_id,kind,graphit_version,os,arch,person,\
     started_at,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8) \
     ON CONFLICT(installation_id) DO UPDATE SET kind=excluded.kind,\
     graphit_version=excluded.graphit_version,os=excluded.os,arch=excluded.arch,\
     person=excluded.person,started_at=excluded.started_at,last_seen=excluded.last_seen",
    "INSERT INTO usage_installations(installation_id,kind,graphit_version,os,arch,person,\
     started_at,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8) \
     ON DUPLICATE KEY UPDATE kind=VALUES(kind),graphit_version=VALUES(graphit_version),\
     os=VALUES(os),arch=VALUES(arch),person=VALUES(person),started_at=VALUES(started_at),\
     last_seen=VALUES(last_seen)",
);
static PROJECT_UPSERT: Sql = Sql::with_mysql(
    "INSERT INTO usage_projects(installation_id,project_id,version,name,first_seen,last_seen) \
     VALUES($1,$2,$3,$4,$5,$5) ON CONFLICT(installation_id,project_id,version) DO UPDATE SET \
     name=excluded.name,last_seen=excluded.last_seen",
    "INSERT INTO usage_projects(installation_id,project_id,version,name,first_seen,last_seen) \
     VALUES($1,$2,$3,$4,$5,$5) ON DUPLICATE KEY UPDATE name=VALUES(name),\
     last_seen=VALUES(last_seen)",
);
/// The versions an installation no longer serves leave its list.
static PROJECTS_STALE: Sql =
    Sql::new("DELETE FROM usage_projects WHERE installation_id=$1 AND last_seen<$2");
static PERSON_UPSERT: Sql = Sql::with_mysql(
    "INSERT INTO usage_people(person,issuer,subject,name,last_seen) VALUES($1,$2,$3,$4,$5) \
     ON CONFLICT(person) DO UPDATE SET name=excluded.name,last_seen=excluded.last_seen",
    "INSERT INTO usage_people(person,issuer,subject,name,last_seen) VALUES($1,$2,$3,$4,$5) \
     ON DUPLICATE KEY UPDATE name=VALUES(name),last_seen=VALUES(last_seen)",
);
static COUNT_ADD: Sql = Sql::with_mysql(
    "INSERT INTO usage_counts(hour,installation_id,category,event,detail,outcome,project_id,\
     version,person,count) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(hour,\
     installation_id,category,event,detail,outcome,project_id,version,person) DO UPDATE SET \
     count=usage_counts.count+excluded.count",
    "INSERT INTO usage_counts(hour,installation_id,category,event,detail,outcome,project_id,\
     version,person,count) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
     ON DUPLICATE KEY UPDATE count=count+VALUES(count)",
);

static TOTAL_INSTALLATIONS: Sql = Sql::with_mysql(
    "SELECT count(*),CAST(COALESCE(SUM(CASE WHEN last_seen>=$1 THEN 1 ELSE 0 END),0) AS BIGINT) \
     FROM usage_installations",
    "SELECT count(*),CAST(COALESCE(SUM(CASE WHEN last_seen>=$1 THEN 1 ELSE 0 END),0) AS SIGNED) \
     FROM usage_installations",
);
static TOTAL_PROJECTS: Sql = Sql::new("SELECT count(DISTINCT project_id) FROM usage_projects");
static TOTAL_PEOPLE: Sql =
    Sql::new("SELECT count(DISTINCT person) FROM usage_counts WHERE hour>=$1 AND person<>''");
static DAILY: Sql = Sql::with_mysql(
    "SELECT hour,category,CAST(SUM(count) AS BIGINT) FROM usage_counts WHERE hour>=$1 GROUP BY hour,category",
    "SELECT hour,category,CAST(SUM(count) AS SIGNED) FROM usage_counts WHERE hour>=$1 GROUP BY hour,category",
);
static INSTALLATIONS: Sql = Sql::with_mysql(
    "SELECT i.installation_id,i.kind,i.graphit_version,i.os,i.arch,p.name,i.started_at,\
     i.first_seen,i.last_seen,\
     (SELECT count(*) FROM usage_projects u WHERE u.installation_id=i.installation_id),\
     (SELECT CAST(COALESCE(SUM(c.count),0) AS BIGINT) FROM usage_counts c \
      WHERE c.installation_id=i.installation_id AND c.hour>=$1) \
     FROM usage_installations i LEFT JOIN usage_people p ON p.person=i.person \
     ORDER BY i.last_seen DESC LIMIT 1000",
    "SELECT i.installation_id,i.kind,i.graphit_version,i.os,i.arch,p.name,i.started_at,\
     i.first_seen,i.last_seen,\
     (SELECT count(*) FROM usage_projects u WHERE u.installation_id=i.installation_id),\
     (SELECT CAST(COALESCE(SUM(c.count),0) AS SIGNED) FROM usage_counts c \
      WHERE c.installation_id=i.installation_id AND c.hour>=$1) \
     FROM usage_installations i LEFT JOIN usage_people p ON p.person=i.person \
     ORDER BY i.last_seen DESC LIMIT 1000",
);
static PROJECTS: Sql = Sql::new(
    "SELECT project_id,version,name,installation_id,last_seen FROM usage_projects \
     ORDER BY project_id,version",
);
static PROJECT_EVENTS: Sql = Sql::with_mysql(
    "SELECT project_id,category,event,outcome,CAST(SUM(count) AS BIGINT) FROM usage_counts \
     WHERE hour>=$1 AND project_id<>'' GROUP BY project_id,category,event,outcome",
    "SELECT project_id,category,event,outcome,CAST(SUM(count) AS SIGNED) FROM usage_counts \
     WHERE hour>=$1 AND project_id<>'' GROUP BY project_id,category,event,outcome",
);
static PEOPLE: Sql = Sql::with_mysql(
    "SELECT c.person,c.category,CAST(SUM(c.count) AS BIGINT),p.name,p.subject,p.last_seen FROM usage_counts c \
     LEFT JOIN usage_people p ON p.person=c.person WHERE c.hour>=$1 AND c.person<>'' \
     GROUP BY c.person,c.category,p.name,p.subject,p.last_seen",
    "SELECT c.person,c.category,CAST(SUM(c.count) AS SIGNED),p.name,p.subject,p.last_seen FROM usage_counts c \
     LEFT JOIN usage_people p ON p.person=c.person WHERE c.hour>=$1 AND c.person<>'' \
     GROUP BY c.person,c.category,p.name,p.subject,p.last_seen",
);
static EVENTS: Sql = Sql::with_mysql(
    "SELECT category,event,detail,outcome,CAST(SUM(count) AS BIGINT) FROM usage_counts WHERE hour>=$1 \
     GROUP BY category,event,detail,outcome ORDER BY CAST(SUM(count) AS BIGINT) DESC LIMIT 200",
    "SELECT category,event,detail,outcome,CAST(SUM(count) AS SIGNED) FROM usage_counts WHERE hour>=$1 \
     GROUP BY category,event,detail,outcome ORDER BY CAST(SUM(count) AS SIGNED) DESC LIMIT 200",
);

fn unavailable(error: Error) -> Error {
    error.context("usage_unavailable")
}
fn invalid(field: &'static str) -> Error {
    Error::invalid("invalid_usage_report", "invalid usage report").on_field(field, "invalid")
}
/// A short lowercase name: `[a-z0-9_.-]`, starting with a letter or digit.
fn slug(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
}
/// Printable text without control characters.
fn printable(value: &str, max: usize) -> bool {
    value.len() <= max && value.trim() == value && !value.chars().any(char::is_control)
}
/// The key a person is stored by: their identity never appears in the counts.
fn person_key(issuer: &str, subject: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"graphit-usage-person-v1\0");
    for part in [issuer, subject] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn time(micros: i64) -> Result<String, Error> {
    rfc3339(micros).ok_or_else(Error::clock)
}

type CountKey = (i64, String, String, String, String, String, String, String);

impl Control {
    /// Stores what `report` carries that `policy` keeps, as `caller`'s. Returns how many events
    /// were counted: 0 for a batch already counted.
    pub async fn record_usage(
        &self,
        caller: &Principal,
        policy: &UsagePolicy,
        report: UsageReport,
    ) -> Result<i64, Error> {
        let UsageReport {
            batch,
            installation,
            projects,
            counts,
        } = report;
        if ulid::Ulid::from_string(&batch).is_err() || batch.len() != 26 {
            return Err(invalid("batch"));
        }
        if !canonical_instance_id(&installation.id) {
            return Err(invalid("installation.id"));
        }
        if !matches!(installation.kind.as_str(), "local" | "server")
            || !slug(&installation.graphit_version.to_ascii_lowercase(), 64)
            || !slug(&installation.os, 32)
            || !slug(&installation.arch, 32)
            || installation.started_at.is_some_and(|t| t < 0)
        {
            return Err(invalid("installation"));
        }
        if projects.len() > USAGE_MAX_PROJECTS {
            return Err(invalid("projects"));
        }
        if counts.len() > USAGE_MAX_COUNTS {
            return Err(invalid("counts"));
        }
        let now = now()?;
        let oldest = now - i64::from(policy.retention_days.max(1)) * DAY_MICROS;
        let caller_person = (!caller.is_service()).then(|| {
            (
                person_key(caller.issuer(), caller.subject()),
                caller.issuer().to_owned(),
                caller.subject().to_owned(),
                caller.display_name().unwrap_or_default().to_owned(),
            )
        });
        let mut people = BTreeMap::new();
        let mut merged: BTreeMap<CountKey, i64> = BTreeMap::new();
        for count in counts {
            let hour = count
                .hour
                .checked_mul(1_000_000)
                .filter(|h| count.hour % 3600 == 0 && *h <= now + HOUR_MICROS)
                .ok_or_else(|| invalid("counts.hour"))?;
            let project = count.project_id.is_empty()
                || (canonical_project_id(&count.project_id)
                    && canonical_version(&count.version)
                    && count.version.len() <= 255);
            if !USAGE_CATEGORIES.contains(&count.category.as_str())
                || !slug(&count.event, 64)
                || !printable(&count.detail, 64)
                || !matches!(count.outcome.as_str(), "ok" | "error" | "cancelled")
                || !project
                || (count.project_id.is_empty() && !count.version.is_empty())
                || !(1..=1_000_000).contains(&count.count)
            {
                return Err(invalid("counts"));
            }
            if let Some(person) = &count.person
                && (person.issuer.is_empty()
                    || person.subject.is_empty()
                    || !printable(&person.issuer, 1024)
                    || !printable(&person.subject, 512)
                    || !printable(&person.name, 512))
            {
                return Err(invalid("counts.person"));
            }
            if hour < oldest || !policy.keeps(&count.category) {
                continue;
            }
            let person = if !policy.people {
                String::new()
            } else if let Some((key, issuer, subject, name)) = &caller_person {
                people.insert(key.clone(), (issuer.clone(), subject.clone(), name.clone()));
                key.clone()
            } else if let Some(person) = count.person {
                let key = person_key(&person.issuer, &person.subject);
                people.insert(key.clone(), (person.issuer, person.subject, person.name));
                key
            } else {
                String::new()
            };
            *merged
                .entry((
                    hour,
                    count.category,
                    count.event,
                    count.detail,
                    count.outcome,
                    count.project_id,
                    count.version,
                    person,
                ))
                .or_default() += count.count;
        }
        for project in &projects {
            if !canonical_project_id(&project.id)
                || !canonical_version(&project.version)
                || project.version.len() > 255
                || !printable(&project.name, 256)
            {
                return Err(invalid("projects"));
            }
        }
        let mut tx = self
            .db()
            .write(self.deadline())
            .await
            .map_err(unavailable)?;
        let id = installation.id.as_str();
        if tx
            .one(&BATCH_SEEN, &[id.into(), batch.as_str().into()])
            .await
            .map_err(unavailable)?
            .is_some()
        {
            tx.commit().await.map_err(unavailable)?;
            return Ok(0);
        }
        tx.exec(&BATCH_INSERT, &[id.into(), batch.into(), now.into()])
            .await
            .map_err(unavailable)?;
        if policy.keeps("installation") {
            let owner = match (&caller_person, policy.people) {
                (Some((key, issuer, subject, name)), true) => {
                    people.insert(key.clone(), (issuer.clone(), subject.clone(), name.clone()));
                    key.clone()
                }
                _ => String::new(),
            };
            tx.exec(
                &INSTALLATION_UPSERT,
                &[
                    id.into(),
                    installation.kind.into(),
                    installation.graphit_version.into(),
                    installation.os.into(),
                    installation.arch.into(),
                    owner.into(),
                    installation.started_at.unwrap_or(0).into(),
                    now.into(),
                ],
            )
            .await
            .map_err(unavailable)?;
        }
        if policy.keeps("project") {
            for project in projects {
                tx.exec(
                    &PROJECT_UPSERT,
                    &[
                        id.into(),
                        project.id.into(),
                        project.version.into(),
                        project.name.into(),
                        now.into(),
                    ],
                )
                .await
                .map_err(unavailable)?;
            }
            tx.exec(&PROJECTS_STALE, &[id.into(), now.into()])
                .await
                .map_err(unavailable)?;
        }
        for (key, (issuer, subject, name)) in people {
            tx.exec(
                &PERSON_UPSERT,
                &[
                    key.into(),
                    issuer.into(),
                    subject.into(),
                    name.into(),
                    now.into(),
                ],
            )
            .await
            .map_err(unavailable)?;
        }
        let mut counted = 0;
        for ((hour, category, event, detail, outcome, project, version, person), count) in merged {
            counted += count;
            tx.exec(
                &COUNT_ADD,
                &[
                    hour.into(),
                    id.into(),
                    category.into(),
                    event.into(),
                    detail.into(),
                    outcome.into(),
                    project.into(),
                    version.into(),
                    person.into(),
                    count.into(),
                ],
            )
            .await
            .map_err(unavailable)?;
        }
        tx.exec(&BATCH_PRUNE, &[(now - BATCH_MEMORY_MICROS).into()])
            .await
            .map_err(unavailable)?;
        tx.exec(&COUNTS_PRUNE, &[oldest.into()])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(counted)
    }

    /// The dashboard over the last `days` days (1 to 366).
    pub async fn usage_summary(&self, days: u32) -> Result<UsageSummary, Error> {
        let days = days.clamp(1, 366);
        let now = now()?;
        let since = (now - i64::from(days) * DAY_MICROS) / HOUR_MICROS * HOUR_MICROS;
        let week = now - 7 * DAY_MICROS;
        let mut tx = self.db().read(self.deadline()).await.map_err(unavailable)?;
        let installations = tx
            .one(&TOTAL_INSTALLATIONS, &[week.into()])
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable(Error::clock()))?;
        let total_projects = tx
            .one(&TOTAL_PROJECTS, &[])
            .await
            .map_err(unavailable)?
            .map_or(Ok(0), |row| row.int(0))?;
        let total_people = tx
            .one(&TOTAL_PEOPLE, &[since.into()])
            .await
            .map_err(unavailable)?
            .map_or(Ok(0), |row| row.int(0))?;
        let daily_rows = tx.all(&DAILY, &[since.into()]).await.map_err(unavailable)?;
        let installation_rows = tx
            .all(&INSTALLATIONS, &[since.into()])
            .await
            .map_err(unavailable)?;
        let project_rows = tx.all(&PROJECTS, &[]).await.map_err(unavailable)?;
        let project_events = tx
            .all(&PROJECT_EVENTS, &[since.into()])
            .await
            .map_err(unavailable)?;
        let people_rows = tx
            .all(&PEOPLE, &[since.into()])
            .await
            .map_err(unavailable)?;
        let event_rows = tx
            .all(&EVENTS, &[since.into()])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;

        let mut total_events = 0;
        let mut daily: BTreeMap<i64, BTreeMap<String, i64>> = BTreeMap::new();
        for row in daily_rows {
            let (hour, count) = (row.int(0)?, row.int(2)?);
            total_events += count;
            *daily
                .entry(hour / DAY_MICROS)
                .or_default()
                .entry(row.text(1)?.to_owned())
                .or_default() += count;
        }
        let daily = daily
            .into_iter()
            .map(|(day, categories)| {
                Ok(UsageDay {
                    day: time(day * DAY_MICROS)?[..10].to_owned(),
                    categories,
                })
            })
            .collect::<Result<_, Error>>()?;
        let installations_view = installation_rows
            .into_iter()
            .map(|row| {
                let started = row.opt_int(6)?.filter(|t| *t > 0);
                Ok(UsageInstallationView {
                    id: row.text(0)?.to_owned(),
                    kind: row.text(1)?.to_owned(),
                    graphit_version: row.text(2)?.to_owned(),
                    os: row.text(3)?.to_owned(),
                    arch: row.text(4)?.to_owned(),
                    person: row.opt_text(5)?.map(str::to_owned),
                    started_at: started.map(time).transpose()?,
                    first_seen: time(row.int(7)?)?,
                    last_seen: time(row.int(8)?)?,
                    projects: row.int(9)?,
                    events: row.int(10)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        let mut projects: BTreeMap<String, (UsageProjectView, Vec<String>)> = BTreeMap::new();
        for row in project_rows {
            let id = row.text(0)?.to_owned();
            let seen = row.int(4)?;
            let entry = projects.entry(id.clone()).or_insert_with(|| {
                (
                    UsageProjectView {
                        id,
                        name: String::new(),
                        versions: Vec::new(),
                        installations: 0,
                        last_seen: String::new(),
                        events: BTreeMap::new(),
                        index_runs: 0,
                        index_failures: 0,
                    },
                    Vec::new(),
                )
            });
            let version = row.text(1)?.to_owned();
            if !entry.0.versions.contains(&version) {
                entry.0.versions.push(version);
            }
            entry.0.name = row.text(2)?.to_owned();
            let installation = row.text(3)?.to_owned();
            if !entry.1.contains(&installation) {
                entry.1.push(installation);
            }
            let seen = time(seen)?;
            if seen > entry.0.last_seen {
                entry.0.last_seen = seen;
            }
        }
        for row in project_events {
            let id = row.text(0)?;
            let Some((view, _)) = projects.get_mut(id) else {
                continue;
            };
            let (event, outcome, count) = (row.text(2)?, row.text(3)?, row.int(4)?);
            *view.events.entry(row.text(1)?.to_owned()).or_default() += count;
            if event == "index" {
                view.index_runs += count;
                if outcome != "ok" {
                    view.index_failures += count;
                }
            }
        }
        let mut people: BTreeMap<String, UsagePersonView> = BTreeMap::new();
        for row in people_rows {
            let key = row.text(0)?.to_owned();
            let view = people.entry(key.clone()).or_insert(UsagePersonView {
                person: key,
                name: row.opt_text(3)?.unwrap_or_default().to_owned(),
                subject: row.opt_text(4)?.unwrap_or_default().to_owned(),
                last_seen: row.opt_int(5)?.map(time).transpose()?.unwrap_or_default(),
                events: BTreeMap::new(),
            });
            *view.events.entry(row.text(1)?.to_owned()).or_default() += row.int(2)?;
        }
        let events = event_rows
            .into_iter()
            .map(|row| {
                Ok(UsageEventView {
                    category: row.text(0)?.to_owned(),
                    event: row.text(1)?.to_owned(),
                    detail: row.text(2)?.to_owned(),
                    outcome: row.text(3)?.to_owned(),
                    count: row.int(4)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(UsageSummary {
            days,
            since: time(since)?,
            totals: UsageTotals {
                installations: installations.int(0)?,
                active_installations: installations.int(1)?,
                projects: total_projects,
                people: total_people,
                events: total_events,
            },
            daily,
            installations: installations_view,
            projects: projects
                .into_values()
                .map(|(mut view, installations)| {
                    view.installations = installations.len() as i64;
                    view
                })
                .collect(),
            people: people.into_values().collect(),
            events,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_people_keys() {
        for ok in ["mcp", "graphit_ast_search", "index", "0.9.0", "x86_64"] {
            assert!(slug(ok, 64), "{ok}");
        }
        for bad in ["", "Tool", "_x", "a b", "a/b"] {
            assert!(!slug(bad, 64), "{bad}");
        }
        assert_eq!(person_key("i", "s").len(), 64);
        assert_ne!(person_key("i", "s"), person_key("is", ""));
    }
}
