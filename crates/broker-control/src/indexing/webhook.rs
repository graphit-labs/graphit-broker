//! Repository webhooks: verify before parsing, deduplicate deliveries, queue one coalesced
//! scan. The payload is only a hint; the worker asks the Git host which branches exist.
use super::{Indexing, queue::Enqueue, sha256_hex};
use crate::{db::Sql, error::Error, flow::now};
use serde::Deserialize;

/// One delivery as the HTTP layer received it.
pub struct WebhookDelivery<'a> {
    pub repository: &'a str,
    /// Lower-cased header names and their values.
    pub header: &'a (dyn Fn(&str) -> Option<String> + Sync),
    pub body: &'a [u8],
}
/// How a delivery was handled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebhookOutcome {
    /// A scan is queued (or already was).
    Queued,
    /// A known delivery ID: nothing new.
    Duplicate,
    /// Valid, but not a branch change (tags, ping, other events).
    Ignored,
}

static REPOSITORY: Sql = Sql::new(
    "SELECT provider,webhook_secret_ciphertext,enabled,project_id,last_scan_at \
     FROM indexing_repositories WHERE id=$1",
);
static RECORD: Sql = Sql::with_mysql(
    "INSERT INTO indexing_webhook_deliveries(repository_id,delivery_hash,event,received_at,outcome) \
     VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
    "INSERT INTO indexing_webhook_deliveries(repository_id,delivery_hash,event,received_at,outcome) \
     VALUES($1,$2,$3,$4,$5) ON DUPLICATE KEY UPDATE outcome=outcome",
);
static DELIVERY: Sql = Sql::new(
    "SELECT received_at FROM indexing_webhook_deliveries WHERE repository_id=$1 AND delivery_hash=$2",
);
static PRUNE: Sql = Sql::new("DELETE FROM indexing_webhook_deliveries WHERE received_at<$1");

fn bad_signature() -> Error {
    Error::unauthenticated("invalid_signature", "the webhook signature is not valid")
}
fn unknown_repository() -> Error {
    Error::not_found("repository_not_found", "no such repository")
}

#[derive(Deserialize)]
struct RefEvent {
    #[serde(rename = "ref", default)]
    reference: Option<String>,
    #[serde(default)]
    ref_type: Option<String>,
}

/// Whether a verified event changes branches: pushes to `refs/heads/*` (including create and
/// delete) and GitHub branch `create`/`delete`. Tags and everything else are ignored.
fn branch_event(provider: &str, event: &str, body: &[u8]) -> Result<bool, Error> {
    let invalid = || Error::invalid("invalid_payload", "the webhook payload is not valid JSON");
    match (provider, event) {
        ("github", "push") | ("generic", "push") => {
            let event: RefEvent = serde_json::from_slice(body).map_err(|_| invalid())?;
            Ok(event
                .reference
                .is_some_and(|r| r.starts_with("refs/heads/")))
        }
        ("github", "create" | "delete") => {
            let event: RefEvent = serde_json::from_slice(body).map_err(|_| invalid())?;
            Ok(event.ref_type.as_deref() == Some("branch"))
        }
        // A generic sender without an event name asks for a scan.
        ("generic", "") => Ok(true),
        _ => Ok(false),
    }
}

impl Indexing {
    /// Verifies one delivery with the repository's secret and queues a scan for a branch
    /// change. A bad or missing signature is `invalid_signature`; nothing is parsed before.
    pub async fn webhook(&self, delivery: WebhookDelivery<'_>) -> Result<WebhookOutcome, Error> {
        if !crate::instance_registry::canonical_project_id(delivery.repository) {
            return Err(unknown_repository());
        }
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let row = tx
            .one(&REPOSITORY, &[delivery.repository.into()])
            .await?
            .ok_or_else(unknown_repository)?;
        tx.commit().await?;
        let provider = row.text(0)?.to_owned();
        let secret = self
            .secrets
            .decrypt(delivery.repository, row.text(1)?)
            .map_err(|_| {
                Error::unavailable(
                    "webhook_secret_unreadable",
                    "the webhook secret cannot be read; rotate it",
                )
            })?;
        let (signature, event, id) = match provider.as_str() {
            "github" => (
                (delivery.header)("x-hub-signature-256"),
                (delivery.header)("x-github-event").unwrap_or_default(),
                (delivery.header)("x-github-delivery"),
            ),
            _ => (
                (delivery.header)("x-graphit-signature-256"),
                (delivery.header)("x-graphit-event").unwrap_or_default(),
                (delivery.header)("idempotency-key"),
            ),
        };
        let signature = signature.ok_or_else(bad_signature)?;
        if !secret.verifies(delivery.body, &signature) {
            return Err(bad_signature());
        }
        let enabled = row.bool(2)?;
        let pinned = row.opt_text(3)?.is_some();
        let last_scan = row.opt_int(4)?;
        if event == "ping" {
            return Ok(WebhookOutcome::Ignored);
        }
        let event = event.trim().to_ascii_lowercase();
        if event.len() > 64 || event.chars().any(|c| !c.is_ascii_graphic()) {
            return Err(Error::invalid("invalid_event", "invalid webhook event"));
        }
        let wanted = branch_event(&provider, &event, delivery.body)?;
        let now = now()?;
        // Deliveries without an ID are hashed by body, which still drops exact replays.
        let delivery_hash = match id.as_deref().map(str::trim).filter(|id| !id.is_empty()) {
            Some(id) if id.len() <= 256 => sha256_hex(id),
            Some(_) => return Err(Error::invalid("invalid_delivery", "invalid delivery ID")),
            None => hex::encode(<sha2::Sha256 as sha2::Digest>::digest(delivery.body)),
        };
        let outcome = if !wanted {
            "ignored"
        } else if !enabled || !pinned {
            "inactive"
        } else {
            "queued"
        };
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        if tx
            .one(
                &DELIVERY,
                &[delivery.repository.into(), delivery_hash.as_str().into()],
            )
            .await?
            .is_some()
        {
            return Ok(WebhookOutcome::Duplicate);
        }
        tx.exec(
            &RECORD,
            &[
                delivery.repository.into(),
                delivery_hash.as_str().into(),
                event.as_str().into(),
                now.into(),
                outcome.into(),
            ],
        )
        .await?;
        if outcome == "queued" {
            let debounced = now.saturating_add(micros(self.config.webhook_debounce));
            let spaced = last_scan
                .map(|at| at.saturating_add(micros(self.config.min_scan_interval)))
                .unwrap_or(0);
            self.enqueue(
                &mut tx,
                Enqueue {
                    repository: delivery.repository,
                    kind: "scan",
                    branch: None,
                    commit: None,
                    force: false,
                    trigger: "webhook",
                    requested_by: "",
                    run_after: debounced.max(spaced),
                    priority: 20,
                },
            )
            .await?;
        }
        tx.commit().await?;
        if outcome == "queued" {
            self.queued();
            Ok(WebhookOutcome::Queued)
        } else {
            Ok(WebhookOutcome::Ignored)
        }
    }

    /// Deletes delivery records older than the retention.
    pub async fn prune_deliveries(&self) -> Result<u64, Error> {
        let before = now()?.saturating_sub(micros(self.config.delivery_retention));
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let pruned = tx.exec(&PRUNE, &[before.into()]).await?;
        tx.commit().await?;
        Ok(pruned)
    }
}

fn micros(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_branch_changes_ask_for_a_scan() {
        let push = |r: &str| format!(r#"{{"ref":"{r}","after":"x"}}"#);
        assert!(branch_event("github", "push", push("refs/heads/main").as_bytes()).unwrap());
        assert!(!branch_event("github", "push", push("refs/tags/v1").as_bytes()).unwrap());
        assert!(branch_event("github", "create", br#"{"ref":"x","ref_type":"branch"}"#).unwrap());
        assert!(!branch_event("github", "delete", br#"{"ref":"x","ref_type":"tag"}"#).unwrap());
        assert!(!branch_event("github", "issues", b"{}").unwrap());
        assert!(branch_event("generic", "", b"anything").unwrap());
        assert!(branch_event("generic", "push", push("refs/heads/a").as_bytes()).unwrap());
        assert!(branch_event("github", "push", b"not json").is_err());
    }
}
