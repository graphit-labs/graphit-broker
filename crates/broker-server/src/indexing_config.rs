//! The `indexing:` section: repository registration, webhooks and the worker job API.
use super::{Budget, ServerError, enabled};
use serde::Deserialize;
use std::{num::NonZeroUsize, time::Duration};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Indexing {
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default)]
    bot: Bot,
    #[serde(default = "allowed_hosts")]
    allowed_hosts: Vec<String>,
    job_timeout: Option<Budget>,
    lease_ttl: Option<Budget>,
    #[serde(default)]
    retry: Retry,
    retain_snapshots: Option<u32>,
    retire_grace: Option<Budget>,
    payload_grace: Option<Budget>,
    reconcile_interval: Option<Budget>,
    max_queued_jobs: Option<u64>,
    #[serde(default)]
    webhook: Webhook,
    request_timeout: Option<Budget>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bot {
    #[serde(default = "bot_username")]
    username: String,
}
impl Default for Bot {
    fn default() -> Self {
        Self {
            username: bot_username(),
        }
    }
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retry {
    max_attempts: Option<u32>,
    base_delay: Option<Budget>,
    max_delay: Option<Budget>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Webhook {
    body_bytes: Option<NonZeroUsize>,
    debounce: Option<Budget>,
    min_scan_interval: Option<Budget>,
    rotation_grace: Option<Budget>,
    bad_signatures_per_minute: Option<u32>,
}
fn bot_username() -> String {
    "graphit-indexer".into()
}
fn allowed_hosts() -> Vec<String> {
    ["github.com", "gitlab.com", "bitbucket.org"]
        .map(String::from)
        .to_vec()
}

/// Validated settings; the runtime adds the Broker's audience, scopes and grant routes.
pub(crate) struct PreparedIndexing {
    pub bot_username: String,
    pub allowed_hosts: Vec<String>,
    pub job_timeout: Duration,
    pub lease_ttl: Duration,
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub retain_snapshots: u32,
    pub retire_grace: Duration,
    pub payload_grace: Duration,
    pub reconcile_interval: Duration,
    pub max_queued_jobs: u64,
    pub rotation_grace: Duration,
    pub bad_signatures_per_minute: u32,
    pub webhook_body_bytes: NonZeroUsize,
    pub debounce: Duration,
    pub min_scan_interval: Duration,
    pub request_timeout: Duration,
    /// Keys the webhook-secret cipher.
    pub pepper: Zeroizing<Box<[u8]>>,
}
broker_security::redacted!(PreparedIndexing);

impl Indexing {
    pub(crate) fn prepare(self, pepper: &[u8]) -> Result<Option<PreparedIndexing>, ServerError> {
        if !self.enabled {
            return Ok(None);
        }
        let seconds = |budget: Option<Budget>, default: u64| {
            budget.map_or(Duration::from_secs(default), |b| b.0)
        };
        let prepared = PreparedIndexing {
            bot_username: self.bot.username,
            allowed_hosts: self
                .allowed_hosts
                .into_iter()
                .map(|host| host.trim().to_ascii_lowercase())
                .collect(),
            job_timeout: seconds(self.job_timeout, 3600),
            lease_ttl: seconds(self.lease_ttl, 120),
            max_attempts: self.retry.max_attempts.unwrap_or(5),
            base_delay: seconds(self.retry.base_delay, 30),
            max_delay: seconds(self.retry.max_delay, 1800),
            retain_snapshots: self.retain_snapshots.unwrap_or(3),
            retire_grace: self.retire_grace.map_or(Duration::ZERO, |b| b.0),
            payload_grace: seconds(self.payload_grace, 30 * 86400),
            reconcile_interval: seconds(self.reconcile_interval, 6 * 3600),
            max_queued_jobs: self.max_queued_jobs.unwrap_or(10_000),
            rotation_grace: seconds(self.webhook.rotation_grace, 3600),
            bad_signatures_per_minute: self.webhook.bad_signatures_per_minute.unwrap_or(20),
            webhook_body_bytes: self
                .webhook
                .body_bytes
                .unwrap_or(NonZeroUsize::new(10 * 1024 * 1024).expect("constant")),
            debounce: seconds(self.webhook.debounce, 10),
            min_scan_interval: seconds(self.webhook.min_scan_interval, 30),
            request_timeout: seconds(self.request_timeout, 10),
            pepper: Zeroizing::new(pepper.to_vec().into_boxed_slice()),
        };
        let valid = !prepared.allowed_hosts.is_empty()
            && prepared.allowed_hosts.iter().all(|host| {
                !host.is_empty()
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            })
            && prepared.lease_ttl >= Duration::from_secs(10)
            && prepared.job_timeout >= prepared.lease_ttl
            && (1..=20).contains(&prepared.max_attempts)
            && prepared.base_delay <= prepared.max_delay
            && (1..=100).contains(&prepared.retain_snapshots)
            && prepared.reconcile_interval >= Duration::from_secs(60)
            && prepared.max_queued_jobs >= 1
            && (1..=10_000).contains(&prepared.bad_signatures_per_minute);
        if !valid {
            eprintln!("invalid indexing settings");
            return Err(ServerError::Configuration);
        }
        Ok(Some(prepared))
    }
}
