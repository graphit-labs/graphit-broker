//! Repository webhooks: verify before parsing, deduplicate deliveries, queue one coalesced
//! scan. The payload is only a hint; the worker asks the Git host which branches exist.
//!
//! How each provider signs, names its events and identifies a delivery (checked 2026-12):
//! - GitHub: `X-Hub-Signature-256: sha256=<hex HMAC-SHA256 of the body>`, `X-GitHub-Event`
//!   (`push`, `create`, `delete`, `ping`), `X-GitHub-Delivery`.
//!   <https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries>,
//!   <https://docs.github.com/en/webhooks/webhook-events-and-payloads>
//! - GitLab: signed webhooks (GA in 19.1) send `webhook-id`, `webhook-timestamp` and
//!   `webhook-signature: v1,<base64 HMAC-SHA256 of "{id}.{timestamp}.{body}">`; older hooks send
//!   the plain `X-Gitlab-Token`. `X-Gitlab-Event` is `Push Hook` for branches (tags are
//!   `Tag Push Hook`); `webhook-id` (or `Idempotency-Key`) identifies the delivery.
//!   <https://docs.gitlab.com/user/project/integrations/webhooks/>,
//!   <https://docs.gitlab.com/user/project/integrations/webhook_events/>
//! - Bitbucket Cloud: `X-Hub-Signature: sha256=<hex>`, `X-Event-Key: repo:push` with
//!   `push.changes[].new|old.type`, `X-Request-UUID`.
//!   <https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/>,
//!   <https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/>
//! - Bitbucket Data Center: `X-Hub-Signature: sha256=<hex>`, `X-Event-Key: repo:refs_changed`
//!   with `changes[].ref.type` (`BRANCH`), `diagnostics:ping` for the test button,
//!   `X-Request-Id`. <https://confluence.atlassian.com/bitbucketserver/manage-webhooks-938025878.html>,
//!   <https://confluence.atlassian.com/bitbucketserver/event-payload-938025882.html>
//! - Gitea and Forgejo: `X-Gitea-Signature` / `X-Forgejo-Signature` (bare hex HMAC-SHA256),
//!   `X-Gitea-Event` / `X-Forgejo-Event` (`push`, `create`, `delete`), `X-Gitea-Delivery` /
//!   `X-Forgejo-Delivery`. An unsigned hook sends empty signatures, which never verify.
//!   <https://docs.gitea.com/usage/webhooks>, <https://forgejo.org/docs/latest/user/webhooks/>
//! - The generic sender: `X-Graphit-Signature-256: sha256=<hex>`, `X-Graphit-Event`,
//!   `Idempotency-Key`.
use super::{Indexing, queue::Enqueue, sha256_hex};
use crate::{db::Sql, error::Error, flow::now};
use broker_security::WebhookSecret;
use serde::Deserialize;
use std::{net::IpAddr, sync::atomic::Ordering};

/// One delivery as the HTTP layer received it.
pub struct WebhookDelivery<'a> {
    pub repository: &'a str,
    /// The sender's address, when the server knows it: bad signatures are limited per address.
    pub peer: Option<IpAddr>,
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
    "SELECT provider,webhook_secret_ciphertext,enabled,project_id,last_scan_at,\
     webhook_secret_previous_ciphertext,webhook_previous_expires_at \
     FROM indexing_repositories WHERE id=$1",
);
/// Signed GitLab deliveries older or newer than this are refused (replay window).
const TIMESTAMP_TOLERANCE_SECONDS: i64 = 300;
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
fn rate_limited() -> Error {
    Error::unavailable(
        "rate_limited",
        "too many deliveries with a bad signature; try again later",
    )
    .with_status(axum::http::StatusCode::TOO_MANY_REQUESTS)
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
/// Bitbucket Cloud `repo:push`: each change's new and old ref.
#[derive(Deserialize)]
struct BitbucketPush {
    push: BitbucketChanges,
}
#[derive(Deserialize)]
struct BitbucketChanges {
    #[serde(default)]
    changes: Vec<BitbucketChange>,
}
#[derive(Deserialize)]
struct BitbucketChange {
    #[serde(default)]
    new: Option<BitbucketRef>,
    #[serde(default)]
    old: Option<BitbucketRef>,
}
#[derive(Deserialize)]
struct BitbucketRef {
    #[serde(rename = "type", default)]
    kind: String,
}
/// Bitbucket Data Center `repo:refs_changed`.
#[derive(Deserialize)]
struct RefsChanged {
    #[serde(default)]
    changes: Vec<RefsChange>,
}
#[derive(Deserialize)]
struct RefsChange {
    #[serde(rename = "ref")]
    reference: RefsChangeRef,
}
#[derive(Deserialize)]
struct RefsChangeRef {
    #[serde(default)]
    id: String,
    #[serde(rename = "type", default)]
    kind: String,
}

/// Whether a verified event changes branches: pushes to `refs/heads/*` (including create and
/// delete) and branch `create`/`delete` events. Tags and everything else are ignored.
fn branch_event(provider: &str, event: &str, body: &[u8]) -> Result<bool, Error> {
    let invalid = || Error::invalid("invalid_payload", "the webhook payload is not valid JSON");
    let heads = |body: &[u8]| -> Result<bool, Error> {
        let event: RefEvent = serde_json::from_slice(body).map_err(|_| invalid())?;
        Ok(event
            .reference
            .is_some_and(|r| r.starts_with("refs/heads/")))
    };
    let branch_ref = |body: &[u8]| -> Result<bool, Error> {
        let event: RefEvent = serde_json::from_slice(body).map_err(|_| invalid())?;
        Ok(event.ref_type.as_deref() == Some("branch"))
    };
    match (provider, event) {
        ("github" | "generic" | "gitea", "push") | ("gitlab", "push hook") => heads(body),
        ("github" | "gitea", "create" | "delete") => branch_ref(body),
        ("bitbucket_cloud", "repo:push") => {
            let event: BitbucketPush = serde_json::from_slice(body).map_err(|_| invalid())?;
            Ok(event.push.changes.iter().any(|change| {
                [&change.new, &change.old]
                    .into_iter()
                    .flatten()
                    .any(|r| r.kind == "branch")
            }))
        }
        ("bitbucket_dc", "repo:refs_changed") => {
            let event: RefsChanged = serde_json::from_slice(body).map_err(|_| invalid())?;
            Ok(event.changes.iter().any(|change| {
                change.reference.kind.eq_ignore_ascii_case("branch")
                    || change.reference.id.starts_with("refs/heads/")
            }))
        }
        // A generic sender without an event name asks for a scan.
        ("generic", "") => Ok(true),
        _ => Ok(false),
    }
}

/// A delivery's provider headers: what proves it, what it is and its ID.
struct Signed {
    proof: Proof,
    event: String,
    id: Option<String>,
}
enum Proof {
    /// `sha256=<hex>` or bare hex over the body.
    Hmac(String),
    /// GitLab signed webhooks.
    Standard {
        id: String,
        timestamp: String,
        signatures: String,
    },
    /// GitLab's plain `X-Gitlab-Token`.
    Token(String),
    Missing,
}
fn signed(provider: &str, header: &(dyn Fn(&str) -> Option<String> + Sync)) -> Signed {
    let hmac = |name: &str| header(name).map_or(Proof::Missing, Proof::Hmac);
    let first = |names: &[&str]| names.iter().find_map(|name| header(name));
    match provider {
        "github" => Signed {
            proof: hmac("x-hub-signature-256"),
            event: header("x-github-event").unwrap_or_default(),
            id: header("x-github-delivery"),
        },
        "gitlab" => {
            let standard = (
                header("webhook-id"),
                header("webhook-timestamp"),
                header("webhook-signature"),
            );
            let proof = match standard {
                (Some(id), Some(timestamp), Some(signatures)) => Proof::Standard {
                    id,
                    timestamp,
                    signatures,
                },
                _ => header("x-gitlab-token").map_or(Proof::Missing, Proof::Token),
            };
            Signed {
                proof,
                event: header("x-gitlab-event").unwrap_or_default(),
                id: first(&["webhook-id", "idempotency-key", "x-gitlab-event-uuid"]),
            }
        }
        "bitbucket_cloud" => Signed {
            proof: hmac("x-hub-signature"),
            event: header("x-event-key").unwrap_or_default(),
            id: first(&["x-request-uuid", "x-hook-uuid"]),
        },
        "bitbucket_dc" => Signed {
            proof: hmac("x-hub-signature"),
            event: header("x-event-key").unwrap_or_default(),
            id: header("x-request-id"),
        },
        "gitea" => Signed {
            proof: first(&["x-forgejo-signature", "x-gitea-signature"])
                .map_or(Proof::Missing, Proof::Hmac),
            event: first(&["x-forgejo-event", "x-gitea-event"]).unwrap_or_default(),
            id: first(&["x-forgejo-delivery", "x-gitea-delivery"]),
        },
        _ => Signed {
            proof: hmac("x-graphit-signature-256"),
            event: header("x-graphit-event").unwrap_or_default(),
            id: header("idempotency-key"),
        },
    }
}
/// Whether `proof` verifies `body` under `secret`. Bitbucket signs `<method>=<hex>`; only
/// `sha256` is accepted.
fn verifies(secret: &WebhookSecret, proof: &Proof, body: &[u8], now_seconds: i64) -> bool {
    match proof {
        Proof::Hmac(signature) => {
            let signature = signature.trim();
            match signature.split_once('=') {
                Some(("sha256", _)) | None => secret.verifies(body, signature),
                Some(_) => false,
            }
        }
        Proof::Standard {
            id,
            timestamp,
            signatures,
        } => {
            let fresh = timestamp
                .trim()
                .parse::<i64>()
                .is_ok_and(|at| (now_seconds - at).abs() <= TIMESTAMP_TOLERANCE_SECONDS);
            fresh && secret.verifies_standard(id, timestamp.trim(), body, signatures)
        }
        Proof::Token(token) => !token.is_empty() && secret.matches_token(token),
        Proof::Missing => false,
    }
}
/// Events a provider sends to test a hook: answered, never queued.
fn ping(provider: &str, event: &str) -> bool {
    matches!(
        (provider, event),
        ("github" | "generic", "ping") | ("bitbucket_dc", "diagnostics:ping")
    )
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
        let unreadable = || {
            Error::unavailable(
                "webhook_secret_unreadable",
                "the webhook secret cannot be read; rotate it",
            )
        };
        let now = now()?;
        // Bad signatures are limited per repository and per sender before any HMAC work.
        let keys = [
            Some(format!("repository:{}", delivery.repository)),
            delivery.peer.map(|ip| format!("ip:{ip}")),
        ];
        let limits = [
            self.config.bad_signatures_per_minute,
            self.config.bad_signatures_per_minute.saturating_mul(3),
        ];
        for (key, limit) in keys.iter().zip(limits) {
            if let Some(key) = key
                && self
                    .bad_signatures
                    .get(key)
                    .is_some_and(|count| count.load(Ordering::Relaxed) >= limit)
            {
                return Err(rate_limited());
            }
        }
        let signed = signed(&provider, delivery.header);
        let now_seconds = now / 1_000_000;
        let current = self
            .secrets
            .decrypt(delivery.repository, row.text(1)?)
            .map_err(|_| unreadable())?;
        let mut valid = verifies(&current, &signed.proof, delivery.body, now_seconds);
        // During a rotation's grace window the previous secret still verifies.
        if !valid
            && let (Some(previous), Some(expires)) = (row.opt_text(5)?, row.opt_int(6)?)
            && expires > now
        {
            let previous = self
                .secrets
                .decrypt(delivery.repository, previous)
                .map_err(|_| unreadable())?;
            valid = verifies(&previous, &signed.proof, delivery.body, now_seconds);
        }
        if !valid {
            for key in keys.into_iter().flatten() {
                self.bad_signatures
                    .get_with(key, Default::default)
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(bad_signature());
        }
        let enabled = row.bool(2)?;
        let pinned = row.opt_text(3)?.is_some();
        let last_scan = row.opt_int(4)?;
        let event = signed.event.trim().to_ascii_lowercase();
        if ping(&provider, &event) {
            return Ok(WebhookOutcome::Ignored);
        }
        let id = signed.id;
        // GitLab names events with spaces (`Push Hook`).
        if event.len() > 64 || event.chars().any(|c| !(c.is_ascii_graphic() || c == ' ')) {
            return Err(Error::invalid("invalid_event", "invalid webhook event"));
        }
        let wanted = branch_event(&provider, &event, delivery.body)?;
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
        assert!(branch_event("gitlab", "push hook", push("refs/heads/a").as_bytes()).unwrap());
        assert!(!branch_event("gitlab", "tag push hook", push("refs/tags/a").as_bytes()).unwrap());
        assert!(branch_event("gitea", "delete", br#"{"ref":"x","ref_type":"branch"}"#).unwrap());
        assert!(!branch_event("gitea", "create", br#"{"ref":"v1","ref_type":"tag"}"#).unwrap());
        let cloud = |new: &str| format!(r#"{{"push":{{"changes":[{{"new":{new},"old":null}}]}}}}"#);
        assert!(
            branch_event(
                "bitbucket_cloud",
                "repo:push",
                cloud(r#"{"type":"branch","name":"a"}"#).as_bytes()
            )
            .unwrap()
        );
        assert!(
            !branch_event(
                "bitbucket_cloud",
                "repo:push",
                cloud(r#"{"type":"tag","name":"v1"}"#).as_bytes()
            )
            .unwrap()
        );
        // A deleted branch has only `old`.
        assert!(
            branch_event(
                "bitbucket_cloud",
                "repo:push",
                br#"{"push":{"changes":[{"new":null,"old":{"type":"branch"}}]}}"#
            )
            .unwrap()
        );
        let dc = |id: &str, kind: &str| {
            format!(
                r#"{{"changes":[{{"ref":{{"id":"{id}","displayId":"x","type":"{kind}"}},"type":"UPDATE"}}]}}"#
            )
        };
        assert!(
            branch_event(
                "bitbucket_dc",
                "repo:refs_changed",
                dc("refs/heads/a", "BRANCH").as_bytes()
            )
            .unwrap()
        );
        assert!(
            !branch_event(
                "bitbucket_dc",
                "repo:refs_changed",
                dc("refs/tags/v", "TAG").as_bytes()
            )
            .unwrap()
        );
        assert!(ping("bitbucket_dc", "diagnostics:ping") && ping("github", "ping"));
        assert!(!ping("gitlab", "ping"));
    }

    fn secret() -> WebhookSecret {
        let protector = broker_security::WebhookSecretProtector::new(zeroize::Zeroizing::new(
            vec![5u8; 32].into_boxed_slice(),
        ))
        .unwrap();
        protector.generate("r").unwrap().0
    }

    #[test]
    fn each_provider_is_verified_from_its_own_headers() {
        let secret = secret();
        let body = br#"{"ref":"refs/heads/main"}"#;
        let signature = secret.sign(body);
        let headers = |pairs: Vec<(&'static str, String)>| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.clone())
            }
        };
        let check = |provider: &str, pairs: Vec<(&'static str, String)>| {
            let header = headers(pairs);
            let signed = signed(provider, &header);
            (
                verifies(&secret, &signed.proof, body, 1_700_000_000),
                signed.event,
                signed.id,
            )
        };
        assert_eq!(
            check(
                "github",
                vec![
                    ("x-hub-signature-256", signature.clone()),
                    ("x-github-event", "push".into()),
                    ("x-github-delivery", "g1".into())
                ]
            ),
            (true, "push".into(), Some("g1".into()))
        );
        // Bitbucket Cloud and Data Center: `X-Hub-Signature` with sha256 only.
        for provider in ["bitbucket_cloud", "bitbucket_dc"] {
            let id = if provider == "bitbucket_dc" {
                "x-request-id"
            } else {
                "x-request-uuid"
            };
            assert_eq!(
                check(
                    provider,
                    vec![
                        ("x-hub-signature", signature.clone()),
                        ("x-event-key", "repo:push".into()),
                        (id, "b1".into())
                    ]
                ),
                (true, "repo:push".into(), Some("b1".into()))
            );
            let sha1 = signature.replacen("sha256=", "sha1=", 1);
            assert!(!check(provider, vec![("x-hub-signature", sha1)]).0);
        }
        // Gitea and Forgejo: bare hex; an unsigned hook sends an empty header.
        let hex = signature.trim_start_matches("sha256=").to_owned();
        assert_eq!(
            check(
                "gitea",
                vec![
                    ("x-forgejo-signature", hex.clone()),
                    ("x-forgejo-event", "push".into()),
                    ("x-forgejo-delivery", "f1".into())
                ]
            ),
            (true, "push".into(), Some("f1".into()))
        );
        assert!(check("gitea", vec![("x-gitea-signature", hex.clone())]).0);
        assert!(!check("gitea", vec![("x-gitea-signature", String::new())]).0);
        assert!(!check("gitea", vec![]).0);
        // GitLab: the plain token, or a fresh Standard Webhooks signature.
        assert!(
            check(
                "gitlab",
                vec![("x-gitlab-token", secret.expose().to_owned())]
            )
            .0
        );
        assert!(!check("gitlab", vec![("x-gitlab-token", "wrong".into())]).0);
        let standard = |timestamp: i64| {
            use base64::Engine;
            use hmac::Mac;
            let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(
                secret.expose().as_bytes(),
            )
            .unwrap();
            mac.update(format!("msg_1.{timestamp}.").as_bytes());
            mac.update(body);
            vec![
                ("webhook-id", "msg_1".to_owned()),
                ("webhook-timestamp", timestamp.to_string()),
                (
                    "webhook-signature",
                    format!(
                        "v1,{}",
                        base64::engine::general_purpose::STANDARD
                            .encode(mac.finalize().into_bytes())
                    ),
                ),
                ("x-gitlab-event", "Push Hook".to_owned()),
            ]
        };
        assert_eq!(
            check("gitlab", standard(1_700_000_100)),
            (true, "Push Hook".into(), Some("msg_1".into()))
        );
        // Outside the replay window the same signature is refused.
        assert!(!check("gitlab", standard(1_700_000_000 - 301)).0);
        // A signature header wins over a token: a bad signature is not rescued by it.
        let mut forged = standard(1_700_000_000);
        forged[2].1 = "v1,AAAA".into();
        forged.push(("x-gitlab-token", secret.expose().to_owned()));
        assert!(!check("gitlab", forged).0);
        assert!(check("generic", vec![("x-graphit-signature-256", signature)]).0);
    }
}
