//! S3 operation and prefix rules, evaluated over the literal Hub selectors.
use crate::{
    ResourceGrantSnapshot, StorageOperation, StorageScope,
    error::Error,
    resource_policy::{InvalidPolicy, Policy, Who, pattern},
};
use regex::bytes::Regex;
use std::collections::BTreeSet;

pub(crate) struct StorageRule {
    operations: Vec<Regex>,
    templates: Vec<String>,
}
pub(crate) struct StorageDecision {
    pub(crate) route: String,
    pub(crate) access: [Vec<String>; 4],
}
pub(crate) fn compile(snapshot: &ResourceGrantSnapshot) -> Result<Vec<StorageRule>, InvalidPolicy> {
    snapshot
        .rules()
        .iter()
        .map(|r| {
            let operations = r
                .s3_operations()
                .iter()
                .map(|s| pattern(s))
                .collect::<Result<Vec<_>, _>>()?;
            let mut templates = Vec::with_capacity(r.s3_prefixes().len());
            for raw in r.s3_prefixes() {
                templates.push(template(raw).ok_or(InvalidPolicy)?);
            }
            Ok(StorageRule {
                operations,
                templates,
            })
        })
        .collect()
}
/// A stored prefix template, trimmed of slashes, when its literal parts are a safe path.
pub(crate) fn template(raw: &str) -> Option<String> {
    let template = raw.trim().trim_matches('/').to_owned();
    // A lexical probe only; placeholder values are never stored or admitted.
    let mut probe = template.clone();
    for name in ["{project}", "{username}", "{organization}", "{subject}"] {
        probe = probe.replace(name, "validation");
    }
    safe_path(&probe).then_some(template)
}
/// The prefixes each operation may reach under `scope`, and the single route serving them.
/// `None` when nothing is granted.
pub(crate) fn evaluate(
    policy: &Policy,
    who: Who<'_>,
    scope: &StorageScope,
    default_route: &str,
) -> Result<Option<StorageDecision>, Error> {
    let matches = policy.storage_matches(who, scope.project_id())?;
    if scope.is_global_hub() && !matches.iter().any(|(_, _, hub)| *hub) {
        return Ok(None);
    }
    let (hub, rules) = (policy.hub()?, policy.storage_rules()?);
    let roots = scope.roots(who);
    let mut route = None::<String>;
    let mut access: [BTreeSet<String>; 4] = Default::default();
    for (index, caps, _) in matches {
        let rule = &rules[index];
        let allowed = StorageOperation::ALL.map(|op| {
            caps[op.index()]
                && (rule.operations.is_empty()
                    || rule
                        .operations
                        .iter()
                        .any(|p| p.is_match(op.name().as_bytes())))
        });
        if !allowed.iter().any(|x| *x) {
            continue;
        }
        let mut prefixes = BTreeSet::new();
        if rule.templates.is_empty() {
            prefixes.extend(roots.iter().cloned());
        }
        for template in &rule.templates {
            let Some(candidate) = render(template, who, scope.project_id())? else {
                continue;
            };
            for root in &roots {
                if let Some(p) = intersect(&candidate, root) {
                    prefixes.insert(p.to_owned());
                }
            }
        }
        if prefixes.is_empty() {
            continue;
        }
        let selected = match hub[index].route.as_str() {
            "" => default_route,
            route => route,
        };
        if route.as_deref().is_some_and(|prior| prior != selected) {
            return Err(Error::unavailable(
                "conflicting_routes",
                "grants select more than one storage route",
            ));
        }
        route = Some(selected.to_owned());
        for op in StorageOperation::ALL {
            if allowed[op.index()] {
                access[op.index()].extend(prefixes.iter().cloned());
            }
        }
    }
    Ok(route.map(|route| StorageDecision {
        route,
        access: access.map(|s| s.into_iter().collect()),
    }))
}
fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && s != "."
        && s != ".."
}
fn safe_path(s: &str) -> bool {
    !s.is_empty() && s.split('/').all(safe_segment)
}
fn render(
    template: &str,
    who: Who<'_>,
    project: Option<&str>,
) -> Result<Option<String>, InvalidPolicy> {
    if project.is_none() && template.contains("{project}") {
        return Ok(None);
    }
    let mut rendered = template.to_owned();
    for (name, value) in [
        ("{project}", project),
        ("{username}", who.username),
        ("{organization}", who.organization),
        ("{subject}", Some(who.subject)),
    ] {
        if rendered.contains(name) {
            let value = value.filter(|v| safe_segment(v)).ok_or(InvalidPolicy)?;
            rendered = rendered.replace(name, value);
        }
    }
    if !safe_path(&rendered) {
        return Err(InvalidPolicy);
    }
    Ok(Some(rendered))
}
fn intersect<'a>(candidate: &'a str, root: &'a str) -> Option<&'a str> {
    if candidate == root
        || candidate
            .strip_prefix(root)
            .is_some_and(|s| s.starts_with('/'))
    {
        Some(candidate)
    } else if root
        .strip_prefix(candidate)
        .is_some_and(|s| s.starts_with('/'))
    {
        Some(root)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal_path_intersections_and_template_grammar() {
        let root = "v1/projects/01D39ZY06FGSCTVN4T2V9PKHFZ/artifacts";
        for ancestor in [
            "v1",
            "v1/projects",
            "v1/projects/01D39ZY06FGSCTVN4T2V9PKHFZ",
        ] {
            assert_eq!(intersect(ancestor, root), Some(root));
        }
        assert_eq!(intersect(root, root), Some(root));
        let child = format!("{root}/task/encoded-id/exact-version/digest");
        assert_eq!(intersect(&child, root), Some(child.as_str()));
        for other in [
            format!("{root}2"),
            format!("{root}-sibling"),
            root.replace("PKHFZ", "PKHG0"),
            "v1/projects/01D39ZY06FGSCTVN4T2V9PKHFZ/registry".into(),
        ] {
            assert_eq!(intersect(&other, root), None);
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-prefix",
            "../escape",
            "a*b",
            "a?b",
            "a[b]",
            "a{unknown}",
            "é",
            "a\0",
        ] {
            assert!(!safe_segment(bad));
        }
        assert!(safe_segment(&"a".repeat(128)));
        assert!(!safe_segment(&"a".repeat(129)));
        assert!(safe_path("v1/projects/valid-name_1.2/artifacts"));
        for bad in [
            "v1//artifacts",
            "v1/../artifacts",
            "/v1/artifacts",
            "v1/artifacts/",
        ] {
            assert!(!safe_path(bad));
        }
    }
}
