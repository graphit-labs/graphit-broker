//! A pushed document is checked before it is stored: the format, that it describes the project
//! and version of the request, the bounds of every field and repository-relative evidence.
use super::wire::{DOCUMENT_FORMAT, Item, MAX_EVIDENCE, MeshDocument};
use crate::{error::Error, instance_registry::canonical_project_id};

/// The largest document body the Broker accepts.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
/// The most interfaces and dependencies one document may hold together.
pub const MAX_ITEMS: usize = 100_000;
const MAX_ALIASES: usize = 256;
const MAX_TEXT: usize = 4096;
const MAX_ATTRIBUTES: usize = 64;
const MAX_PATH: usize = 1024;

fn refused(field: &'static str, reason: &'static str, message: &'static str) -> Error {
    Error::invalid("invalid_mesh_document", message).on_field(field, reason)
}

/// A version name: 1 to 255 bytes, no surrounding space and no control characters.
pub fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 255
        && version.trim() == version
        && !version.chars().any(char::is_control)
}
fn plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}
/// A path inside the repository, written with `/`: never absolute, a drive, a URL or `..`.
pub fn repository_relative(path: &str) -> bool {
    plain(path, MAX_PATH)
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path
            .split('/')
            .next()
            .is_some_and(|first| first.contains(':'))
        && path
            .split('/')
            .all(|segment| segment != ".." && segment != ".")
}

/// Parses `bytes` as the document of `project_id` at `version`.
pub fn parse_document(
    bytes: &[u8],
    project_id: &str,
    version: &str,
) -> Result<MeshDocument, Error> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(refused(
            "document",
            "too_large",
            "The mesh document is too large",
        ));
    }
    let document: MeshDocument = serde_json::from_slice(bytes).map_err(|_| {
        refused(
            "document",
            "invalid_json",
            "The body is not a graphit.mesh/v1 document",
        )
    })?;
    validate(&document, project_id, version)?;
    Ok(document)
}

/// Checks a parsed document against the request's project and version.
pub fn validate(document: &MeshDocument, project_id: &str, version: &str) -> Result<(), Error> {
    if document.format != DOCUMENT_FORMAT {
        return Err(refused(
            "format",
            "unsupported",
            "The document format must be graphit.mesh/v1",
        ));
    }
    if !canonical_project_id(&document.project.id) || document.project.id != project_id {
        return Err(refused(
            "project.id",
            "mismatch",
            "The document describes another project",
        ));
    }
    if !plain(&document.project.name, 256) || document.project.name.trim() != document.project.name
    {
        return Err(refused(
            "project.name",
            "invalid",
            "The project name is invalid",
        ));
    }
    if !valid_version(&document.version) {
        return Err(refused("version", "invalid", "The version name is invalid"));
    }
    if document.version != version {
        return Err(refused(
            "version",
            "mismatch",
            "The document describes another version",
        ));
    }
    if document
        .commit
        .as_deref()
        .is_some_and(|commit| !plain(commit, 128))
    {
        return Err(refused("commit", "invalid", "The commit is invalid"));
    }
    if document.generated_at.len() > 64
        || chrono::DateTime::parse_from_rfc3339(&document.generated_at).is_err()
    {
        return Err(refused(
            "generated_at",
            "invalid",
            "generated_at must be an RFC 3339 time",
        ));
    }
    if document.digest.len() != 64
        || !document
            .digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused(
            "digest",
            "invalid",
            "The digest must be a lower-case SHA-256 hex string",
        ));
    }
    if document.aliases.len() > MAX_ALIASES
        || document
            .aliases
            .iter()
            .any(|alias| !plain(alias, 255) || alias.chars().any(char::is_whitespace))
    {
        return Err(refused("aliases", "invalid", "An alias is invalid"));
    }
    if document.interfaces.len() + document.dependencies.len() > MAX_ITEMS {
        return Err(refused(
            "document",
            "too_many_items",
            "The document holds more than 100000 items",
        ));
    }
    for item in &document.interfaces {
        check_item(item, "interfaces", true)?;
    }
    for item in &document.dependencies {
        check_item(item, "dependencies", false)?;
    }
    Ok(())
}

fn check_item(item: &Item, field: &'static str, interface: bool) -> Result<(), Error> {
    if !plain(&item.identity, MAX_TEXT) {
        return Err(refused(
            field,
            "identity",
            "An identity is empty or invalid",
        ));
    }
    if item.role.provides() != interface {
        return Err(refused(
            field,
            "role",
            "An item's role does not fit its list (serves, publishes, owns or exports for interfaces; calls, subscribes, links, reads, writes or uses for dependencies)",
        ));
    }
    if item.version.as_deref().is_some_and(|v| !plain(v, 255)) {
        return Err(refused(field, "version", "An item version is invalid"));
    }
    if item.attributes.len() > MAX_ATTRIBUTES
        || item.attributes.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                || value.len() > MAX_TEXT
                || value.chars().any(char::is_control)
        })
    {
        return Err(refused(
            field,
            "attributes",
            "An item's attributes are invalid",
        ));
    }
    if let Some(target) = &item.target
        && (!plain(&target.project, 256)
            || target.version.as_deref().is_some_and(|v| !valid_version(v)))
    {
        return Err(refused(field, "target", "An item's target is invalid"));
    }
    if item.evidence.len() > MAX_EVIDENCE {
        return Err(refused(
            field,
            "evidence",
            "An item carries more than 8 evidence locations",
        ));
    }
    for evidence in &item.evidence {
        if !repository_relative(&evidence.path) {
            return Err(refused(
                field,
                "evidence_path",
                "Evidence paths must be relative to the repository",
            ));
        }
        if evidence.end_line < evidence.start_line {
            return Err(refused(
                field,
                "evidence_lines",
                "An evidence span ends before it starts",
            ));
        }
    }
    if item
        .note
        .as_deref()
        .is_some_and(|note| note.len() > MAX_TEXT)
    {
        return Err(refused(field, "note", "An item's note is too long"));
    }
    Ok(())
}
