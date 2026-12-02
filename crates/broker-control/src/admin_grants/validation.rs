//! Grant normalization and whole-policy validation. Each refusal names the field at fault.
use super::invalid_grant;
use crate::{AdminGrantRoutes, ResourceGrantRule, ResourceGrantSnapshot, error::Error};

fn refused(field: &'static str, reason: &'static str, message: &'static str) -> Error {
    invalid_grant().on_field(field, reason).saying(message)
}
fn text(field: &'static str, value: &str, max: usize, required: bool) -> Result<(), Error> {
    if required && value.is_empty() {
        return Err(refused(field, "required", "This field is required"));
    }
    if value.chars().count() > max {
        return Err(refused(field, "too_long", "The value is too long"));
    }
    if value.chars().any(char::is_control) {
        return Err(refused(
            field,
            "invalid",
            "The value contains control characters",
        ));
    }
    Ok(())
}
fn set(field: &'static str, values: &[String], max: usize) -> Result<Vec<String>, Error> {
    let mut values = values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(|value| {
            text(field, value, max, true)?;
            Ok(value.to_owned())
        })
        .collect::<Result<Vec<_>, Error>>()?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}
fn audience(access: &str, principal: &str) -> Result<(), Error> {
    match access {
        "global" | "anonymous" | "authenticated" if principal.is_empty() => Ok(()),
        "global" | "anonymous" | "authenticated" => Err(refused(
            "principal",
            "not_allowed",
            "This audience takes no principal",
        )),
        "user" | "team" | "organization" | "subject" if !principal.is_empty() => Ok(()),
        "user" | "team" | "organization" | "subject" => Err(refused(
            "principal",
            "required",
            "This audience needs a principal",
        )),
        _ => Err(refused("access", "invalid", "Unknown audience")),
    }
}
pub(crate) fn normalized(
    input: &crate::AdminGrantInput,
    id: &str,
) -> Result<crate::AdminGrantInput, Error> {
    let grant = crate::AdminGrantInput {
        id: id.trim().to_owned(),
        name: input.name.trim().to_owned(),
        access: input.access.trim().to_ascii_lowercase(),
        principal: input.principal.trim().to_owned(),
        capabilities: set("capabilities", &input.capabilities, 128)?,
        projects: set("projects", &input.projects, 256)?,
        s3_operations: set("s3_operations", &input.s3_operations, 32)?,
        s3_prefixes: set("s3_prefixes", &input.s3_prefixes, 512)?,
        s3_route: input.s3_route.trim().to_owned(),
    };
    if !crate::identity::safe_identity_segment(&grant.id, 128) {
        return Err(refused(
            "id",
            "invalid",
            "Use 1-128 letters, digits, dots, dashes or underscores",
        ));
    }
    if grant.capabilities.is_empty() {
        return Err(refused(
            "capabilities",
            "required",
            "Choose at least one capability",
        ));
    }
    text("name", &grant.name, 256, true)?;
    text("principal", &grant.principal, 512, false)?;
    text("s3_route", &grant.s3_route, 128, false)?;
    audience(&grant.access, &grant.principal)?;
    Ok(grant)
}

/// The first field of `rule` the policy cannot compile, or, when `serve`, the server cannot
/// serve. Only the rule being written is checked against the storage configuration: grants
/// written earlier never block a new one (a model grant does not depend on storage).
fn rule_problem(
    rule: &ResourceGrantRule,
    routes: &AdminGrantRoutes,
    serve: bool,
) -> Result<(), Error> {
    use crate::resource_policy::pattern;
    if !crate::identity::safe_identity_segment(rule.id(), 128) {
        return Err(refused("id", "invalid", "Invalid grant id"));
    }
    if rule.capabilities().is_empty() {
        return Err(refused(
            "capabilities",
            "required",
            "Choose at least one capability",
        ));
    }
    text("name", rule.name(), 256, true)?;
    text("principal", rule.principal(), 512, false)?;
    audience(rule.access_kind(), rule.principal())?;
    if !rule.principal().is_empty() && pattern(rule.principal()).is_err() {
        return Err(refused(
            "principal",
            "invalid_pattern",
            "The principal is not a valid pattern",
        ));
    }
    if rule
        .projects()
        .iter()
        .any(|p| p.trim() != "*" && !crate::instance_registry::canonical_project_id(p.trim()))
    {
        return Err(refused(
            "projects",
            "invalid_project",
            "A project is not a valid project id",
        ));
    }
    if serve && !rule.s3_route().is_empty() && !routes.names.contains(rule.s3_route()) {
        return Err(refused(
            "s3_route",
            "unknown_route",
            "This storage route is not configured on the Broker",
        ));
    }
    for capability in rule.capabilities() {
        let pattern = pattern(capability).map_err(|_| {
            refused(
                "capabilities",
                "invalid_pattern",
                "A capability is not a valid pattern",
            )
        })?;
        let s3 = pattern.is_match(b"s3")
            || crate::StorageOperation::ALL
                .iter()
                .any(|op| pattern.is_match(format!("s3:{}", op.name()).as_bytes()));
        // Without any storage route the Broker serves no storage: storage capabilities are
        // inert until it is configured, and do not stop the rest of the grant.
        if serve
            && s3
            && rule.s3_route().is_empty()
            && !routes.names.is_empty()
            && !routes.names.contains(&routes.default)
        {
            return Err(refused(
                "s3_route",
                "required",
                "Storage access needs a storage route; the Broker has no default route",
            ));
        }
    }
    if rule.s3_operations().iter().any(|op| pattern(op).is_err()) {
        return Err(refused(
            "s3_operations",
            "invalid_pattern",
            "A storage operation is not a valid pattern",
        ));
    }
    if rule
        .s3_prefixes()
        .iter()
        .any(|raw| crate::storage_policy::template(raw).is_none())
    {
        return Err(refused(
            "s3_prefixes",
            "invalid_prefix",
            "A storage prefix is not a safe path",
        ));
    }
    Ok(())
}

/// Checks the whole rule set after a write; `written` names the grant the write created or
/// replaced (none for a delete).
pub(crate) fn validate_snapshot(
    snapshot: &ResourceGrantSnapshot,
    routes: &AdminGrantRoutes,
    written: Option<&str>,
) -> Result<(), Error> {
    for rule in snapshot.rules() {
        rule_problem(rule, routes, written == Some(rule.id()))?;
    }
    if !crate::Policy::compile(snapshot).is_valid() {
        return Err(invalid_grant());
    }
    Ok(())
}
