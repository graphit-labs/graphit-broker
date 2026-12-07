//! Broker-wide Hub artifacts every Graphit client installs and keeps in each project on
//! every `graphit init` and `graphit sync`, and the authenticated client projection.
use crate::stored_document::{DocumentHttpConfig, StoredDocument};
use axum::Router;
use broker_control::{Control, Error, canonical_project_id, hub_name};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::Arc};

/// The most entries one document holds.
const MAX_ENTRIES: usize = 256;
/// The longest artifact ID, every `/`-separated component included.
const MAX_ID_BYTES: usize = 1024;
/// The longest version spec.
const MAX_VERSION_BYTES: usize = 128;
/// The client's artifact types (`ArtifactType`).
const ARTIFACT_TYPES: [&str; 11] = [
    "skill",
    "command",
    "workflow",
    "agent",
    "rule",
    "mcp",
    "ast",
    "knowledge",
    "language",
    "power",
    "hook",
];

/// Git hook events a `hook` artifact may be named for (Graphit Code's `git_hooks::Event`).
const GIT_EVENTS: [&str; 28] = [
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// A hook artifact's file name, the ID's last part: `<name>.<event>.sh` (a shell script) or
/// `<name>.<event>.md` (instructions the client's default agent checks). Events that speak a
/// protocol with Git take no `.md` hook.
fn valid_hook(id: &str) -> bool {
    let file = id.rsplit('/').next().unwrap_or(id);
    let Some((rest, runner)) = file.rsplit_once('.') else {
        return false;
    };
    let Some((name, event)) = rest.rsplit_once('.') else {
        return false;
    };
    !name.is_empty()
        && GIT_EVENTS.contains(&event)
        && match runner {
            "sh" => true,
            "md" => !matches!(event, "proc-receive" | "fsmonitor-watchman"),
            _ => false,
        }
}

/// The stored list, in the administrator's order.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    artifacts: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// The producing project's ULID.
    producer: String,
    artifact_type: String,
    id: String,
    /// `latest`, a release prefix `MAJOR` or `MAJOR.MINOR`, or a concrete version when `exact`.
    version: String,
    exact: bool,
    enabled: bool,
}

fn invalid(index: usize, message: &str) -> Error {
    Error::invalid(
        "invalid_required_artifact",
        format!("artifact {}: {message}", index + 1),
    )
}

/// Each `/`-separated component follows the Hub's artifact-name rule.
fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES && id.split('/').all(hub_name)
}

fn release_prefix(version: &str) -> bool {
    let number = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) && part.parse::<u64>().is_ok()
    };
    match version.split_once('.') {
        Some((major, minor)) => number(major) && number(minor),
        None => number(version),
    }
}

fn valid_version(version: &str, exact: bool) -> Result<(), &'static str> {
    if version.is_empty()
        || version.len() > MAX_VERSION_BYTES
        || version.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("version must be 1 to 128 characters without spaces or control characters");
    }
    let latest = version.eq_ignore_ascii_case("latest");
    match (exact, latest) {
        (true, true) => Err("latest cannot be exact"),
        (true, false) => Ok(()),
        (false, _) if version == "latest" || release_prefix(version) => Ok(()),
        (false, _) => {
            Err("version must be latest, MAJOR or MAJOR.MINOR, or a concrete version marked exact")
        }
    }
}

impl StoredDocument for Document {
    const UNAVAILABLE: (&'static str, &'static str) = (
        "required_artifacts_unavailable",
        "the required artifacts are unavailable",
    );
    const FORBIDDEN: &'static str = "required_artifacts_forbidden";
    const TOO_LARGE: (&'static str, &'static str) = (
        "required_artifacts_too_large",
        "the required-artifact document is too large",
    );

    fn validate(&self) -> Result<(), Error> {
        if self.artifacts.len() > MAX_ENTRIES {
            return Err(Error::invalid(
                "too_many_required_artifacts",
                format!("at most {MAX_ENTRIES} required artifacts are allowed"),
            ));
        }
        let mut seen = HashSet::new();
        for (index, entry) in self.artifacts.iter().enumerate() {
            if !canonical_project_id(&entry.producer) {
                return Err(invalid(index, "producer must be a project ULID"));
            }
            if !ARTIFACT_TYPES.contains(&entry.artifact_type.as_str()) {
                return Err(invalid(
                    index,
                    &format!("artifact_type must be one of {}", ARTIFACT_TYPES.join(", ")),
                ));
            }
            if !valid_id(&entry.id) {
                return Err(invalid(
                    index,
                    "id must be a Hub artifact name: /-separated components without \\ < > : \" | ? *, control characters, surrounding spaces, a trailing dot or reserved device names",
                ));
            }
            if entry.artifact_type == "hook" && !valid_hook(&entry.id) {
                return Err(invalid(
                    index,
                    "a hook id ends in <name>.<event>.sh or <name>.<event>.md, with a Git hook event such as pre-commit",
                ));
            }
            valid_version(&entry.version, entry.exact)
                .map_err(|message| invalid(index, message))?;
            if !seen.insert((&entry.producer, &entry.artifact_type, &entry.id)) {
                return Err(invalid(
                    index,
                    "the same producer, artifact_type and id is already listed",
                ));
            }
        }
        Ok(())
    }

    /// `{"v":1,"artifacts":[...]}`: the enabled entries in order, without `enabled`.
    fn projection(self) -> serde_json::Value {
        let artifacts = self
            .artifacts
            .into_iter()
            .filter(|entry| entry.enabled)
            .map(|entry| {
                serde_json::json!({
                    "producer": entry.producer,
                    "artifact_type": entry.artifact_type,
                    "id": entry.id,
                    "version": entry.version,
                    "exact": entry.exact,
                })
            })
            .collect::<Vec<_>>();
        serde_json::json!({"v":1,"artifacts":artifacts})
    }
}

/// `/v1/hub/required-artifacts` for clients; the admin read/write routes take admin cookies.
pub fn required_artifacts_router(control: Arc<Control>, config: DocumentHttpConfig) -> Router {
    crate::stored_document::router::<Document>(
        control,
        config,
        "/v1/hub/required-artifacts",
        "/admin/api/v1/required-artifacts",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stored_document::{MAX_BYTES, load, save};
    use serde_json::{Value, json};

    const PRODUCER: &str = "01J0000000000000000000000A";

    fn entry(id: &str, version: &str, exact: bool, enabled: bool) -> Value {
        json!({"producer":PRODUCER,"artifact_type":"skill","id":id,"version":version,"exact":exact,"enabled":enabled})
    }
    fn document(artifacts: Vec<Value>) -> Document {
        serde_json::from_value(json!({ "artifacts": artifacts })).unwrap()
    }
    fn rejected(artifacts: Vec<Value>) -> String {
        let error = document(artifacts).validate().unwrap_err();
        assert_eq!(error.kind, broker_control::ErrorKind::Invalid);
        error.message.into_owned()
    }

    #[test]
    fn the_client_projection_keeps_enabled_entries_in_order() {
        let stored = document(vec![
            entry("zeta", "latest", false, true),
            entry("alpha", "1.2.3", true, false),
            json!({"producer":PRODUCER,"artifact_type":"hook","id":"lint.pre-commit.sh","version":"2","exact":false,"enabled":true}),
            entry("beta", "1.4", false, true),
        ]);
        stored.validate().unwrap();
        assert_eq!(
            stored.projection(),
            json!({"v":1,"artifacts":[
                {"producer":PRODUCER,"artifact_type":"skill","id":"zeta","version":"latest","exact":false},
                {"producer":PRODUCER,"artifact_type":"hook","id":"lint.pre-commit.sh","version":"2","exact":false},
                {"producer":PRODUCER,"artifact_type":"skill","id":"beta","version":"1.4","exact":false},
            ]})
        );
        assert_eq!(
            Document::default().projection(),
            json!({"v":1,"artifacts":[]})
        );
    }

    #[test]
    fn validation_names_the_entry_and_the_rule() {
        let mut bad = entry("a", "latest", false, true);
        bad["producer"] = json!("01j0000000000000000000000a");
        assert!(rejected(vec![bad]).contains("artifact 1: producer"));
        let mut nil = entry("a", "latest", false, true);
        nil["producer"] = json!("00000000000000000000000000");
        assert!(rejected(vec![nil]).contains("producer"));
        let mut kind = entry("a", "latest", false, true);
        kind["artifact_type"] = json!("plugin");
        assert!(
            rejected(vec![entry("ok", "1", false, true), kind])
                .contains("artifact 2: artifact_type")
        );
        for id in [
            "lint.pre-commit",
            "lint.nope.sh",
            "a/x.pre-commit.txt",
            "x.proc-receive.md",
        ] {
            let mut hook = entry(id, "1", false, true);
            hook["artifact_type"] = json!("hook");
            assert!(rejected(vec![hook]).contains("a hook id ends in"), "{id:?}");
        }
        for id in ["", "a//b", "a/", "con", "x.", "a|b", " a", "a\u{7}"] {
            assert!(
                rejected(vec![entry(id, "latest", false, true)]).contains("id must"),
                "{id:?}"
            );
        }
        assert!(
            rejected(vec![entry(&"a".repeat(MAX_ID_BYTES + 1), "1", false, true)])
                .contains("id must")
        );
        for (version, exact) in [
            ("latest", true),
            ("LATEST", true),
            ("1.2.3", false),
            ("v1", false),
            ("1.", false),
            ("+1", false),
            ("", false),
            ("1 2", true),
            ("next", false),
        ] {
            assert!(
                rejected(vec![entry("a", version, exact, true)]).contains("artifact 1:"),
                "{version:?} exact={exact}"
            );
        }
        assert!(
            rejected(vec![entry(
                "a",
                &"1".repeat(MAX_VERSION_BYTES + 1),
                true,
                true
            )])
            .contains("version")
        );
        assert!(
            rejected(vec![
                entry("a", "1", false, true),
                entry("a", "2", false, false)
            ])
            .contains("artifact 2: the same producer")
        );
        // The same ID under another type is a different artifact.
        let mut other = entry("a", "1", false, true);
        other["artifact_type"] = json!("rule");
        document(vec![
            entry("a", "1", false, true),
            other,
            entry("team/a", "v2.0.0", true, true),
        ])
        .validate()
        .unwrap();
    }

    #[test]
    fn documents_are_bounded() {
        let many = (0..=MAX_ENTRIES)
            .map(|i| entry(&format!("a{i}"), "latest", false, true))
            .collect();
        let error = document(many).validate().unwrap_err();
        assert_eq!(error.code, "too_many_required_artifacts");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("required-artifacts.json");
        std::fs::write(&path, vec![b' '; MAX_BYTES + 1]).unwrap();
        assert_eq!(
            load::<Document>(&path).err().unwrap().code,
            "required_artifacts_unavailable"
        );
    }

    #[test]
    fn saves_replace_the_file_atomically_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/required-artifacts.json");
        assert!(load::<Document>(&path).unwrap().artifacts.is_empty());
        let first = save(&path, document(vec![entry("a", "1", false, true)])).unwrap();
        assert_eq!(first.artifacts.len(), 1);
        save(
            &path,
            document(vec![
                entry("b", "latest", false, true),
                entry("a", "2.1", false, false),
            ]),
        )
        .unwrap();
        let reloaded = load::<Document>(&path).unwrap();
        assert_eq!(
            serde_json::to_value(&reloaded).unwrap(),
            json!({"artifacts":[entry("b", "latest", false, true), entry("a", "2.1", false, false)]})
        );
        // A rejected document leaves the stored one and no temporary file behind.
        assert!(save(&path, document(vec![entry("a", "latest", true, true)])).is_err());
        assert_eq!(load::<Document>(&path).unwrap().artifacts.len(), 2);
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["required-artifacts.json"]);
        // A stored file the Broker would reject is never served.
        std::fs::write(
            &path,
            json!({"artifacts":[entry("a", "next", false, true)]}).to_string(),
        )
        .unwrap();
        assert!(load::<Document>(&path).is_err());
    }
}
