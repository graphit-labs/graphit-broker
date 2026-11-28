//! The compiled grant policy: PROJECT/Presence glob selectors and literal Hub selectors.
//!
//! A [`Policy`] is compiled once per grants revision and shared. Each family compiles on its
//! own, so a rule that is invalid for one family only disables the capabilities that use it.
use crate::{
    ResourceGrantSnapshot, StorageOperation, error::Error, instance_registry::canonical_project_id,
    storage_policy::StorageRule,
};
use globset::GlobBuilder;
use regex::bytes::Regex;
use std::collections::HashSet;

/// The stored policy cannot be evaluated for this capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InvalidPolicy;
impl From<InvalidPolicy> for Error {
    fn from(_: InvalidPolicy) -> Self {
        Error::unavailable("invalid_policy", "the resource grant policy is invalid")
    }
}

/// The attributes a rule can select on, borrowed from an authenticated caller.
#[derive(Clone, Copy)]
pub(crate) struct Who<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) username: Option<&'a str>,
    pub(crate) organization: Option<&'a str>,
    pub(crate) teams: &'a [String],
}

enum Selector {
    Global,
    Anonymous,
    Authenticated,
    User(Regex),
    Team(Regex),
    Organization(Regex),
    Subject(Regex),
}
impl Selector {
    fn matches(&self, who: Who<'_>) -> bool {
        match self {
            Self::Global | Self::Authenticated => true,
            Self::Anonymous => false,
            Self::User(p) => who.username.is_some_and(|v| p.is_match(v.as_bytes())),
            Self::Team(p) => who.teams.iter().any(|team| p.is_match(team.as_bytes())),
            Self::Organization(p) => who.organization.is_some_and(|v| p.is_match(v.as_bytes())),
            Self::Subject(p) => {
                p.is_match(who.subject.as_bytes())
                    || p.is_match(format!("{}|{}", who.issuer, who.subject).as_bytes())
            }
        }
    }
}
struct GlobRule {
    selector: Selector,
    capabilities: Vec<Regex>,
    projects: Vec<String>,
}

enum HubSelector {
    Global,
    Anonymous,
    Authenticated,
    User(String),
    Team(String),
    Organization(String),
    Subject(String),
}
impl HubSelector {
    fn matches(&self, who: Option<Who<'_>>) -> bool {
        match self {
            Self::Global => true,
            Self::Anonymous => who.is_none(),
            Self::Authenticated => who.is_some(),
            Self::User(value) => who.and_then(|u| u.username) == Some(value.as_str()),
            Self::Team(value) => who.is_some_and(|u| u.teams.iter().any(|t| t == value)),
            Self::Organization(value) => who.and_then(|u| u.organization) == Some(value.as_str()),
            Self::Subject(value) => who.is_some_and(|u| {
                u.subject == value
                    || value
                        .strip_prefix(u.issuer)
                        .and_then(|v| v.strip_prefix('|'))
                        == Some(u.subject)
            }),
        }
    }
}
pub(crate) struct HubRule {
    selector: HubSelector,
    capabilities: Vec<Regex>,
    /// Trimmed project ids, or `*`.
    pub(crate) projects: Vec<String>,
    /// The trimmed S3 route; empty selects the configured default.
    pub(crate) route: String,
}
impl HubRule {
    fn grants(&self, capability: &[u8]) -> bool {
        self.capabilities.iter().any(|p| p.is_match(capability))
    }
}

/// One discovery selector: a single project or every project.
#[derive(serde::Serialize)]
pub struct HubProjectSelector {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    all: Option<bool>,
}
impl HubProjectSelector {
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }
    pub fn is_all(&self) -> bool {
        self.all == Some(true)
    }
}

/// Every rule at one grants revision, compiled.
pub struct Policy {
    revision: i64,
    project: Result<Vec<GlobRule>, InvalidPolicy>,
    hub: Result<Vec<HubRule>, InvalidPolicy>,
    storage: Result<Vec<StorageRule>, InvalidPolicy>,
}
broker_security::redacted!(Policy);

impl Policy {
    pub fn compile(snapshot: &ResourceGrantSnapshot) -> Self {
        let hub = compile_hub(snapshot);
        let storage = match &hub {
            Ok(_) => crate::storage_policy::compile(snapshot),
            Err(error) => Err(*error),
        };
        Self {
            revision: snapshot.revision(),
            project: compile_project(snapshot),
            hub,
            storage,
        }
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    /// Every capability family compiles; admin writes refuse anything less.
    pub(crate) fn is_valid(&self) -> bool {
        self.project.is_ok() && self.hub.is_ok() && self.storage.is_ok()
    }

    /// One rule grants `capability` to the caller for `project`, or for every project
    /// (no project list, or `*`) when `project` is `None`.
    pub(crate) fn allows(
        &self,
        who: Who<'_>,
        capability: &str,
        project: Option<&str>,
    ) -> Result<bool, InvalidPolicy> {
        Ok(self.project.as_ref().map_err(|e| *e)?.iter().any(|rule| {
            rule.selector.matches(who)
                && rule
                    .capabilities
                    .iter()
                    .any(|p| p.is_match(capability.as_bytes()))
                && (rule.projects.is_empty()
                    || rule
                        .projects
                        .iter()
                        .any(|p| p == "*" || Some(p.as_str()) == project))
        }))
    }

    pub(crate) fn hub(&self) -> Result<&[HubRule], InvalidPolicy> {
        self.hub.as_deref().map_err(|e| *e)
    }
    pub(crate) fn storage_rules(&self) -> Result<&[StorageRule], InvalidPolicy> {
        self.storage.as_deref().map_err(|e| *e)
    }
    /// The Hub rules (by index) that grant `hub` to the caller.
    pub(crate) fn hub_matches<'p>(
        &'p self,
        who: Option<Who<'_>>,
    ) -> Result<impl Iterator<Item = (usize, &'p HubRule)>, InvalidPolicy> {
        let rules = self.hub()?;
        let matched: Vec<_> = rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.selector.matches(who) && rule.grants(b"hub"))
            .collect();
        Ok(matched.into_iter())
    }
    /// Distinct project selectors the caller may discover, in rule order.
    pub(crate) fn hub_selectors(
        &self,
        who: Option<Who<'_>>,
    ) -> Result<Vec<HubProjectSelector>, InvalidPolicy> {
        let mut seen = HashSet::new();
        let mut selectors = Vec::new();
        for (_, rule) in self.hub_matches(who)? {
            let all = rule.projects.is_empty().then_some(None);
            for key in all.into_iter().chain(
                rule.projects
                    .iter()
                    .map(|p| (p != "*").then_some(p.as_str())),
            ) {
                if seen.insert(key) {
                    selectors.push(HubProjectSelector {
                        id: key.map(str::to_owned),
                        all: key.is_none().then_some(true),
                    });
                }
            }
        }
        Ok(selectors)
    }
    pub(crate) fn allows_inference(
        &self,
        who: Option<Who<'_>>,
        capability: &[u8],
    ) -> Result<bool, InvalidPolicy> {
        Ok(self
            .hub()?
            .iter()
            .any(|rule| rule.selector.matches(who) && rule.grants(capability)))
    }
    /// For each Hub rule matching the caller and `project` (no list, `*`, or the project):
    /// the storage operations its capabilities grant and whether it grants `hub`.
    pub(crate) fn storage_matches(
        &self,
        who: Who<'_>,
        project: Option<&str>,
    ) -> Result<Vec<(usize, [bool; 4], bool)>, InvalidPolicy> {
        let mut matching = Vec::new();
        for (index, rule) in self.hub()?.iter().enumerate() {
            if !rule.selector.matches(Some(who))
                || !(rule.projects.is_empty()
                    || rule
                        .projects
                        .iter()
                        .any(|p| p == "*" || Some(p.as_str()) == project))
            {
                continue;
            }
            let ops = StorageOperation::ALL.map(|op| {
                rule.grants(b"s3") || rule.grants(format!("s3:{}", op.name()).as_bytes())
            });
            matching.push((index, ops, rule.grants(b"hub")));
        }
        Ok(matching)
    }
}

fn compile_project(snapshot: &ResourceGrantSnapshot) -> Result<Vec<GlobRule>, InvalidPolicy> {
    snapshot
        .rules()
        .iter()
        .map(|rule| {
            let selector = match rule.access_kind().trim().to_ascii_lowercase().as_str() {
                "global" => Selector::Global,
                "anonymous" => Selector::Anonymous,
                "authenticated" => Selector::Authenticated,
                "user" => Selector::User(pattern(rule.principal())?),
                "team" => Selector::Team(pattern(rule.principal())?),
                "organization" => Selector::Organization(pattern(rule.principal())?),
                "subject" => Selector::Subject(pattern(rule.principal())?),
                _ => return Err(InvalidPolicy),
            };
            if rule.capabilities().is_empty()
                || rule
                    .projects()
                    .iter()
                    .any(|p| p != "*" && !canonical_project_id(p))
            {
                return Err(InvalidPolicy);
            }
            Ok(GlobRule {
                selector,
                capabilities: patterns(rule.capabilities())?,
                projects: rule.projects().to_vec(),
            })
        })
        .collect()
}
fn compile_hub(snapshot: &ResourceGrantSnapshot) -> Result<Vec<HubRule>, InvalidPolicy> {
    snapshot
        .rules()
        .iter()
        .map(|rule| {
            let principal = rule.principal().trim().to_owned();
            let selector = match rule.access_kind().trim().to_ascii_lowercase().as_str() {
                "global" => HubSelector::Global,
                "anonymous" => HubSelector::Anonymous,
                "authenticated" => HubSelector::Authenticated,
                "user" => HubSelector::User(principal),
                "team" => HubSelector::Team(principal),
                "organization" => HubSelector::Organization(principal),
                "subject" => HubSelector::Subject(principal),
                _ => return Err(InvalidPolicy),
            };
            let projects: Vec<String> = rule
                .projects()
                .iter()
                .map(|p| p.trim().to_owned())
                .collect();
            if rule.capabilities().is_empty()
                || projects
                    .iter()
                    .any(|p| p != "*" && !canonical_project_id(p))
            {
                return Err(InvalidPolicy);
            }
            Ok(HubRule {
                selector,
                capabilities: patterns(rule.capabilities())?,
                projects,
                route: rule.s3_route().trim().to_owned(),
            })
        })
        .collect()
}
fn patterns(values: &[String]) -> Result<Vec<Regex>, InvalidPolicy> {
    values.iter().map(|v| pattern(v)).collect()
}

/// Compiled grant globs. A pattern compiles to the same regex in every grants revision, so
/// sharing compilations across revisions never changes a decision.
static PATTERNS: std::sync::LazyLock<moka::sync::Cache<String, Regex>> =
    std::sync::LazyLock::new(|| moka::sync::Cache::new(4096));

/// A case-exact glob over bytes: `*` and `?` stay within one `/` segment, `**` crosses them.
pub(crate) fn pattern(value: &str) -> Result<Regex, InvalidPolicy> {
    let value = value.trim();
    if value.is_empty() {
        return Err(InvalidPolicy);
    }
    if let Some(compiled) = PATTERNS.get(value) {
        return Ok(compiled);
    }
    let glob = GlobBuilder::new(value)
        .case_insensitive(false)
        .literal_separator(true)
        .backslash_escape(true)
        .allow_unclosed_class(false)
        .empty_alternates(false)
        .build()
        .map_err(|_| InvalidPolicy)?;
    // An anchored byte regex keeps identifier bytes as they are on every OS; the path-based
    // matcher would normalise Windows backslashes.
    let compiled = Regex::new(glob.regex()).map_err(|_| InvalidPolicy)?;
    PATTERNS.insert(value.to_owned(), compiled.clone());
    Ok(compiled)
}

/// A per-principal cache partition for model results; never authority.
pub(crate) fn inference_cache_scope(who: Option<Who<'_>>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"graphit-rerank-principal-v1");
    match who {
        None => hash.update([0]),
        Some(who) => {
            hash.update([1]);
            for field in [who.issuer, who.subject, who.organization.unwrap_or("")] {
                hash.update((field.len() as u64).to_le_bytes());
                hash.update(field.as_bytes());
            }
        }
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_grants::snapshot_from_json;
    const LOCAL: Who<'static> = Who {
        issuer: "local",
        subject: "alice-subject",
        username: Some("alice"),
        organization: Some("org/team"),
        teams: &[],
    };
    fn teams() -> Vec<String> {
        vec!["a,b".into(), "dev".into()]
    }
    fn user(teams: &[String]) -> Who<'_> {
        Who { teams, ..LOCAL }
    }
    fn rule(
        id: &str,
        access: &str,
        principal: &str,
        caps: &[&str],
        projects: &[&str],
    ) -> serde_json::Value {
        serde_json::json!({"id":id,"name":"synthetic","access_kind":access,"principal":principal,"s3_route":"","capabilities":caps,"projects":projects,"s3_operations":[],"s3_prefixes":[]})
    }
    fn policy(rules: Vec<serde_json::Value>) -> Policy {
        Policy::compile(&snapshot_from_json(1, &serde_json::Value::Array(rules)))
    }
    #[test]
    fn empty_inventory_requires_explicit_any_project_publish_on_the_same_rule() {
        let project = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let t = teams();
        for projects in [&[][..], &["*"][..]] {
            let p = policy(vec![rule(
                "a",
                "user",
                "alice",
                &["presence:publish"],
                projects,
            )]);
            assert!(p.allows(user(&t), "presence:publish", None).unwrap());
        }
        for rules in [
            vec![rule(
                "a",
                "user",
                "alice",
                &["presence:publish"],
                &[project],
            )],
            vec![
                rule("a", "user", "alice", &["presence:read"], &[]),
                rule("b", "user", "alice", &["presence:publish"], &[project]),
            ],
            vec![rule("a", "user", "bob", &["presence:publish"], &[])],
            vec![rule("a", "user", "alice", &["hub:admin"], &[])],
            vec![rule("a", "anonymous", "", &["presence:publish"], &[])],
        ] {
            assert!(
                !policy(rules)
                    .allows(user(&t), "presence:publish", None)
                    .unwrap()
            );
        }
        let p = policy(vec![
            rule("a", "user", "alice", &["presence:publish"], &[]),
            rule("b", "team", "[", &["presence:read"], &[project]),
        ]);
        assert_eq!(
            p.allows(user(&t), "presence:publish", None),
            Err(InvalidPolicy)
        );
    }
    #[test]
    fn same_rule_explicit_capability_and_project_never_combine_cross_grants() {
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let b = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        let t = teams();
        let p = policy(vec![
            rule("a", "user", "alice", &["presence:read"], &[a]),
            rule("b", "user", "alice", &["presence:publish"], &[b]),
        ]);
        assert!(p.allows(user(&t), "presence:read", Some(a)).unwrap());
        assert!(!p.allows(user(&t), "presence:publish", Some(a)).unwrap());
        assert!(!p.allows(user(&t), "presence:read", Some(b)).unwrap());
        for projects in [vec![], vec!["*"]] {
            let p = policy(vec![rule(
                "a",
                "authenticated",
                "",
                &["presence:*"],
                &projects,
            )]);
            assert!(p.allows(user(&t), "presence:publish", Some(b)).unwrap());
        }
        let p = policy(vec![rule("a", "global", "", &["hub"], &[])]);
        assert!(!p.allows(user(&t), "presence:read", Some(a)).unwrap());
        assert!(
            !policy(vec![])
                .allows(user(&t), "presence:read", Some(a))
                .unwrap()
        );
    }
    #[test]
    fn current_principal_selectors_are_case_exact_native_patterns() {
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let t = teams();
        for (access, principal, expected) in [
            ("global", "", true),
            ("anonymous", "", false),
            (" authenticated ", "", true),
            (" USER ", " ali?e ", true),
            ("user", "Alice", false),
            ("team", "d[ae]v", true),
            ("team", "a,b", true),
            ("organization", "org/*", true),
            ("organization", "org*", false),
            ("subject", "alice-subject", true),
            ("subject", "local|alice-*", true),
            ("subject", "other|alice-*", false),
        ] {
            let p = policy(vec![rule("a", access, principal, &["presence:read"], &[a])]);
            assert_eq!(
                p.allows(user(&t), "presence:read", Some(a)).unwrap(),
                expected,
                "{access}/{principal}"
            );
        }
    }
    #[test]
    fn native_glob_regex_preserves_literal_bytes_and_documents_recursion() {
        for (pat, value, expected) in [
            ("*", "a/b", false),
            ("?", "é", false),
            ("??", "é", true),
            ("é", "é", true),
            ("a?", "ab", true),
            ("a[0-9]", "a7", true),
            ("[!a]", "b", true),
            ("[^a]", "b", true),
            (r"a\*", "a*", true),
            (r"a\?", "a?", true),
            (r"a\\b", r"a\b", true),
            (r"a\\b", "a/b", false),
            ("{a,b}", "a", true),
            ("{a,{b,c}}", "a", true),
            ("{a,{b,c}}", "b", true),
            ("{a,{b,c}}", "c", true),
            ("**", "a/b", true),
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/x/y/b", true),
            ("a/**", "a", false),
            ("[ab]", "z", false),
            ("a,b", "a", false),
            ("abc", "ABC", false),
        ] {
            assert_eq!(
                pattern(pat).unwrap().is_match(value.as_bytes()),
                expected,
                "{pat}/{value}"
            );
        }
        for pat in ["", " ", "[", "[z-a]", "{a,b", r"a\"] {
            assert!(pattern(pat).is_err(), "{pat}");
        }
    }
    #[test]
    fn whole_policy_validation_precedes_any_allow() {
        let good = rule("a", "global", "", &["presence:*"], &[]);
        let t = teams();
        for bad in [
            rule("b", "admin", "", &["presence:read"], &[]),
            rule("b", "user", "", &["presence:read"], &[]),
            rule("b", "user", "[", &["presence:read"], &[]),
            rule("b", "user", "alice", &[], &[]),
            rule("b", "user", "alice", &[" "], &[]),
            rule("b", "user", "alice", &["["], &[]),
            rule("b", "user", "alice", &["presence:read"], &["global"]),
            rule(
                "b",
                "user",
                "alice",
                &["presence:read"],
                &["00000000000000000000000000"],
            ),
            rule(
                "b",
                "user",
                "alice",
                &["presence:read"],
                &["01arz3ndektsv4rrffq69g5fav"],
            ),
        ] {
            let p = policy(vec![good.clone(), bad]);
            assert_eq!(
                p.allows(user(&t), "presence:read", None),
                Err(InvalidPolicy)
            );
            assert!(!p.is_valid());
        }
        assert!(policy(vec![good]).is_valid());
    }
    #[test]
    fn hub_selectors_are_literal_and_deduplicated() {
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let t = teams();
        let p = policy(vec![
            rule("a", "user", "alice", &["hub"], &[a, "*"]),
            rule("b", "team", "dev", &["h?b"], &[a]),
            rule("c", "user", "ali*", &["hub"], &[]),
            rule("d", "anonymous", "", &["hub"], &[]),
        ]);
        let selectors = p.hub_selectors(Some(user(&t))).unwrap();
        let shown: Vec<_> = selectors.iter().map(|s| (s.id(), s.is_all())).collect();
        // Each rule's projects are sorted, so `*` comes before ids.
        assert_eq!(shown, [(None, true), (Some(a), false)]);
        let anonymous = p.hub_selectors(None).unwrap();
        assert_eq!(anonymous.len(), 1);
        assert!(anonymous[0].is_all());
        assert!(p.allows_inference(None, b"hub").unwrap());
        assert!(!p.allows_inference(Some(user(&t)), b"rerank").unwrap());
        let subject = policy(vec![rule(
            "a",
            "subject",
            "local|alice-subject",
            &["hub"],
            &[],
        )]);
        assert_eq!(subject.hub_selectors(Some(user(&t))).unwrap().len(), 1);
    }
    #[test]
    fn native_attributes_and_canonical_subject_are_policy_inputs() {
        let project = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let dev = vec!["dev".to_owned()];
        let native = Who {
            issuer: "https://issuer.test",
            subject: "broker-sub",
            username: Some("alice"),
            organization: Some("org"),
            teams: &dev,
        };
        for (kind, principal, allowed) in [
            ("subject", "broker-sub", true),
            ("subject", "https://issuer.test|broker-*", true),
            ("subject", "upstream|original-sub", false),
            ("user", "alice", true),
            ("user", "Alice", false),
            ("team", "de?", true),
            ("organization", "org", true),
            ("anonymous", "", false),
            ("authenticated", "", true),
            ("global", "", true),
        ] {
            let p = policy(vec![rule("a", kind, principal, &["task:read"], &[project])]);
            assert_eq!(
                p.allows(native, "task:read", Some(project)).unwrap(),
                allowed
            );
        }
        let bare = Who {
            username: None,
            organization: None,
            teams: &[],
            ..native
        };
        for kind in ["user", "organization", "team"] {
            let p = policy(vec![rule("a", kind, "*", &["task:read"], &[project])]);
            assert!(!p.allows(bare, "task:read", Some(project)).unwrap());
        }
        let empty_org = Who {
            organization: Some(""),
            ..bare
        };
        let p = policy(vec![rule(
            "a",
            "organization",
            "*",
            &["task:read"],
            &[project],
        )]);
        assert!(p.allows(empty_org, "task:read", Some(project)).unwrap());
        let p = policy(vec![rule(
            "a",
            "authenticated",
            "",
            &["hub", "presence:*", "s3:read"],
            &[project],
        )]);
        assert!(!p.allows(native, "task:read", Some(project)).unwrap());
    }
}
