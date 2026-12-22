//! Usage reported by the Graphit installations signed in to this Broker.
//!
//! The console edits the usage settings (which event categories to keep, whether counts name
//! people, how many days to keep them), stored like the agent instructions in one JSON file.
//! Installations read what the settings keep from `GET /v1/usage/policy` and send hourly
//! counts to `POST /v1/usage/events`, which stores only what the settings keep, in the
//! Broker's database (`broker_control::usage`). The console's dashboard reads them from
//! `GET /admin/api/v1/usage`.
use crate::{
    http::{Authenticated, Ingress, finish, json_body, no_store_layer, within},
    stored_document::{DocumentHttpConfig, StoredDocument, load},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{
    Accept, Control, Error, USAGE_CATEGORIES, UsageCount, UsageInstallation, UsagePerson,
    UsagePolicy, UsageProject, UsageReport,
};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc, time::Duration};

/// The largest report body.
const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_RETENTION_DAYS: u32 = 365;

/// The stored settings. A Broker without the file keeps every category, anonymously, for a
/// year.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UsageSettings {
    categories: Vec<String>,
    people: bool,
    #[serde(default = "retention_days")]
    retention_days: u32,
}
fn retention_days() -> u32 {
    DEFAULT_RETENTION_DAYS
}
impl Default for UsageSettings {
    fn default() -> Self {
        Self {
            categories: USAGE_CATEGORIES.iter().map(|c| (*c).to_owned()).collect(),
            people: false,
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }
}
impl UsageSettings {
    fn policy(self) -> UsagePolicy {
        UsagePolicy {
            categories: self.categories,
            people: self.people,
            retention_days: self.retention_days,
        }
    }
}
impl StoredDocument for UsageSettings {
    const UNAVAILABLE: (&'static str, &'static str) = (
        "usage_settings_unavailable",
        "the usage settings are unavailable",
    );
    const FORBIDDEN: &'static str = "usage_settings_forbidden";
    const TOO_LARGE: (&'static str, &'static str) = (
        "usage_settings_too_large",
        "the usage settings are too large",
    );

    fn validate(&self) -> Result<(), Error> {
        let mut seen = Vec::new();
        for category in &self.categories {
            if !USAGE_CATEGORIES.contains(&category.as_str()) || seen.contains(&category) {
                return Err(Error::invalid(
                    "invalid_usage_category",
                    "unknown or repeated usage category",
                )
                .on_field("categories", "invalid"));
            }
            seen.push(category);
        }
        if !(1..=3650).contains(&self.retention_days) {
            return Err(Error::invalid(
                "invalid_usage_retention",
                "keep usage between 1 and 3650 days",
            )
            .on_field("retention_days", "invalid"));
        }
        Ok(())
    }

    /// What installations send: the categories to count and whether to name people.
    fn projection(self) -> serde_json::Value {
        serde_json::json!({"categories": self.categories, "people": self.people})
    }
}

/// The settings file and how its routes authenticate; reports take the same bearers as the
/// settings' client route (Broker JWTs and service credentials of `audience`).
pub struct UsageHttpConfig {
    pub settings: DocumentHttpConfig,
}

struct UsageState {
    control: Arc<Control>,
    accept: Accept,
    timeout: Duration,
    file: PathBuf,
}
impl Ingress for UsageState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

/// `/v1/usage/policy`, `/admin/api/v1/usage/settings` and `/v1/usage/events`.
pub fn usage_router(control: Arc<Control>, config: UsageHttpConfig) -> Result<Router, Error> {
    let settings = config.settings;
    if settings.audience.trim().is_empty() || !crate::http::valid_timeout(settings.timeout) {
        return Err(Error::configuration());
    }
    let state = Arc::new(UsageState {
        control: control.clone(),
        accept: Accept {
            native: true,
            local: Some(settings.audience.clone()),
            ..Accept::default()
        },
        timeout: settings.timeout,
        file: settings.file.clone(),
    });
    let events = finish(
        Router::new()
            .route("/v1/usage/events", post(report))
            .layer(DefaultBodyLimit::max(MAX_REPORT_BYTES))
            .with_state(state),
    )
    .reset_fallback()
    .layer(no_store_layer());
    Ok(crate::stored_document::router::<UsageSettings>(
        control,
        settings,
        "/v1/usage/policy",
        "/admin/api/v1/usage/settings",
    )
    .merge(events))
}

/// Mirrored by graphit-code (`graphit-auth/src/usage.rs`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportWire {
    batch: String,
    installation: InstallationWire,
    #[serde(default)]
    projects: Vec<ProjectWire>,
    #[serde(default)]
    counts: Vec<CountWire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationWire {
    id: String,
    kind: String,
    version: String,
    os: String,
    arch: String,
    /// Unix seconds.
    started_at: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectWire {
    id: String,
    version: String,
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CountWire {
    /// The hour's start, in Unix seconds.
    hour: i64,
    category: String,
    event: String,
    #[serde(default)]
    detail: String,
    outcome: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    version: String,
    person: Option<PersonWire>,
    count: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonWire {
    issuer: String,
    subject: String,
    #[serde(default)]
    name: String,
}
#[derive(Serialize)]
struct ReportedWire {
    counted: i64,
    policy: serde_json::Value,
}

async fn report(
    State(state): State<Arc<UsageState>>,
    Authenticated(caller): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    within(state.timeout, async {
        let wire = json_body::<ReportWire>(request).await?;
        let file = state.file.clone();
        let settings = tokio::task::spawn_blocking(move || load::<UsageSettings>(&file))
            .await
            .map_err(|_| Error::unavailable("usage_unavailable", "usage is unavailable"))??;
        let policy = settings.policy();
        let started_at = wire
            .installation
            .started_at
            .map(|seconds| seconds.checked_mul(1_000_000).unwrap_or(-1));
        let report = UsageReport {
            batch: wire.batch,
            installation: UsageInstallation {
                id: wire.installation.id,
                kind: wire.installation.kind,
                graphit_version: wire.installation.version,
                os: wire.installation.os,
                arch: wire.installation.arch,
                started_at,
            },
            projects: wire
                .projects
                .into_iter()
                .map(|p| UsageProject {
                    id: p.id,
                    version: p.version,
                    name: p.name,
                })
                .collect(),
            counts: wire
                .counts
                .into_iter()
                .map(|c| UsageCount {
                    hour: c.hour,
                    category: c.category,
                    event: c.event,
                    detail: c.detail,
                    outcome: c.outcome,
                    project_id: c.project,
                    version: c.version,
                    person: c.person.map(|p| UsagePerson {
                        issuer: p.issuer,
                        subject: p.subject,
                        name: p.name,
                    }),
                    count: c.count,
                })
                .collect(),
        };
        let counted = state.control.record_usage(&caller, &policy, report).await?;
        let policy = serde_json::json!({"categories": policy.categories, "people": policy.people});
        Ok(Json(ReportedWire { counted, policy }).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_to_every_category_anonymously() {
        let settings = UsageSettings::default();
        assert!(settings.validate().is_ok());
        assert_eq!(
            settings.projection(),
            serde_json::json!({"categories":["installation","project","mcp","web"],"people":false})
        );
        let bad = UsageSettings {
            categories: vec!["mcp".into(), "mcp".into()],
            people: true,
            retention_days: 30,
        };
        assert!(bad.validate().is_err());
        let bad = UsageSettings {
            categories: vec!["telemetry".into()],
            people: true,
            retention_days: 30,
        };
        assert!(bad.validate().is_err());
        let bad = UsageSettings {
            categories: vec![],
            people: false,
            retention_days: 0,
        };
        assert!(bad.validate().is_err());
    }
}
