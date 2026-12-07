//! Broker-wide instruction drafts and the authenticated sync projection.
use crate::stored_document::{DocumentHttpConfig, StoredDocument};
use axum::Router;
use broker_control::{Control, Error};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// The stored drafts.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    templates: BTreeMap<String, Draft>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    markdown: String,
    enabled: bool,
}

fn valid_name(name: &str) -> bool {
    name.ends_with(".md")
        && !name.starts_with("defaults/")
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

impl StoredDocument for Document {
    const UNAVAILABLE: (&'static str, &'static str) = (
        "instructions_unavailable",
        "the instructions are unavailable",
    );
    const FORBIDDEN: &'static str = "instructions_forbidden";
    const TOO_LARGE: (&'static str, &'static str) = (
        "instruction_document_too_large",
        "the instruction document is too large",
    );

    fn validate(&self) -> Result<(), Error> {
        let mut syntax = minijinja::Environment::new();
        for (name, draft) in &self.templates {
            if !valid_name(name) || draft.markdown.contains('\0') {
                return Err(Error::invalid(
                    "invalid_instruction_template",
                    "invalid instruction template path",
                ));
            }
            if draft.enabled && syntax.add_template(name, &draft.markdown).is_err() {
                return Err(Error::invalid(
                    "invalid_instruction_syntax",
                    "invalid instruction template syntax",
                ));
            }
        }
        Ok(())
    }

    /// `{"templates":{name: markdown}}` for the enabled drafts.
    fn projection(self) -> serde_json::Value {
        let templates = self
            .templates
            .into_iter()
            .filter_map(|(name, draft)| draft.enabled.then_some((name, draft.markdown)))
            .collect::<BTreeMap<_, _>>();
        serde_json::json!({"templates":templates})
    }
}

/// `/v1/agent-instructions` for clients; the admin read/write routes take admin cookies.
pub fn instruction_overrides_router(control: Arc<Control>, config: DocumentHttpConfig) -> Router {
    crate::stored_document::router::<Document>(
        control,
        config,
        "/v1/agent-instructions",
        "/admin/api/v1/agent-instructions",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stored_document::load;

    #[test]
    fn sync_returns_the_enabled_templates() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"{"templates":{"a.md":{"markdown":"A","enabled":true},"b.md":{"markdown":"B","enabled":false}}}"#,
        )
        .unwrap();
        let document = load::<Document>(file.path()).unwrap();
        assert_eq!(
            serde_json::to_value(&document).unwrap(),
            serde_json::json!({"templates":{"a.md":{"markdown":"A","enabled":true},"b.md":{"markdown":"B","enabled":false}}})
        );
        assert_eq!(
            document.projection(),
            serde_json::json!({"templates":{"a.md":"A"}})
        );
    }
}
