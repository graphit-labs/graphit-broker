//! "What can this principal do on this project?" and "who loses what when this grant goes?",
//! answered by the same authorization code that admits requests.
use crate::{
    Action, Capability, Control, ModelKind, Module, PresenceOp, ResourceGrantSnapshot,
    StorageOperation, StorageScope,
    control::allows_who,
    error::Error,
    local_users::{self, Key, LocalUserRow},
    resource_grants,
    resource_policy::{Policy, Who},
    storage_policy,
};
use std::collections::BTreeSet;

/// Every capability the access view reports, in display order.
pub const ACCESS_CAPABILITIES: [&str; 20] = [
    "hub",
    "s3:read",
    "s3:write",
    "s3:publish",
    "s3:delete",
    "task:read",
    "memory:read",
    "knowledge:read",
    "ast:read",
    "answer:read",
    "mesh:read",
    "task:write",
    "memory:write",
    "knowledge:write",
    "ast:write",
    "answer:write",
    "presence:read",
    "presence:publish",
    "embeddings",
    "rerank",
];
/// Capabilities that do not depend on the project.
const UNSCOPED: [&str; 2] = ["embeddings", "rerank"];
/// Stands for "a project no grant names": the largest ULID, which no grant lists in practice.
const OTHER_PROJECT: &str = "7ZZZZZZZZZZZZZZZZZZZZZZZZZ";

fn invalid_principal() -> Error {
    Error::invalid("invalid_principal", "Invalid principal").on_field("principal", "invalid")
}

/// Who to evaluate: `user:<username>`, `team:<name>`, `organization:<name>`,
/// `subject:<issuer|subject>`, `authenticated` or `anonymous`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AccessPrincipal {
    User(String),
    Team(String),
    Organization(String),
    Subject(String),
    Authenticated,
    Anonymous,
}
impl AccessPrincipal {
    pub fn parse(value: &str) -> Result<Self, Error> {
        let value = value.trim();
        let named = |rest: &str, make: fn(String) -> Self| {
            let rest = rest.trim();
            if rest.is_empty() || rest.chars().count() > 512 || rest.chars().any(char::is_control) {
                return Err(invalid_principal());
            }
            Ok(make(rest.to_owned()))
        };
        match value.split_once(':') {
            _ if value == "authenticated" => Ok(Self::Authenticated),
            _ if value == "anonymous" => Ok(Self::Anonymous),
            Some(("user", rest)) => named(rest, Self::User),
            Some(("team", rest)) => named(rest, Self::Team),
            Some(("organization", rest)) => named(rest, Self::Organization),
            Some(("subject", rest)) => named(rest, Self::Subject),
            _ => Err(invalid_principal()),
        }
    }
    fn of_rule(access: &str, principal: &str) -> Vec<Self> {
        match access {
            "user" => vec![Self::User(principal.to_owned())],
            "team" => vec![Self::Team(principal.to_owned())],
            "organization" => vec![Self::Organization(principal.to_owned())],
            "subject" => vec![Self::Subject(principal.to_owned())],
            "authenticated" => vec![Self::Authenticated],
            "anonymous" => vec![Self::Anonymous],
            _ => vec![Self::Authenticated, Self::Anonymous],
        }
    }
}
impl std::fmt::Display for AccessPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(v) => write!(f, "user:{v}"),
            Self::Team(v) => write!(f, "team:{v}"),
            Self::Organization(v) => write!(f, "organization:{v}"),
            Self::Subject(v) => write!(f, "subject:{v}"),
            Self::Authenticated => f.write_str("authenticated"),
            Self::Anonymous => f.write_str("anonymous"),
        }
    }
}

/// The attributes a rule selects on, owned. `None` attributes are absent from the caller.
#[derive(Default)]
struct Caller {
    anonymous: bool,
    issuer: String,
    subject: String,
    username: Option<String>,
    organization: Option<String>,
    teams: Vec<String>,
}
impl Caller {
    fn local(user: &LocalUserRow) -> Self {
        Self {
            anonymous: false,
            issuer: crate::local_bearer::LOCAL_ISSUER.to_owned(),
            subject: user.subject.clone(),
            username: Some(user.username.clone()),
            organization: Some(user.organization.clone()),
            teams: user.teams.clone(),
        }
    }
    fn of(principal: &AccessPrincipal) -> Self {
        match principal {
            AccessPrincipal::User(name) => Self {
                username: Some(name.clone()),
                ..Self::default()
            },
            AccessPrincipal::Team(team) => Self {
                teams: vec![team.clone()],
                ..Self::default()
            },
            AccessPrincipal::Organization(org) => Self {
                organization: Some(org.clone()),
                ..Self::default()
            },
            AccessPrincipal::Subject(value) => {
                let (issuer, subject) = value.split_once('|').unwrap_or(("", value));
                Self {
                    issuer: issuer.to_owned(),
                    subject: subject.to_owned(),
                    ..Self::default()
                }
            }
            AccessPrincipal::Authenticated => Self::default(),
            AccessPrincipal::Anonymous => Self {
                anonymous: true,
                ..Self::default()
            },
        }
    }
    fn who(&self) -> Option<Who<'_>> {
        (!self.anonymous).then(|| Who {
            issuer: &self.issuer,
            subject: &self.subject,
            username: self.username.as_deref(),
            organization: self.organization.as_deref(),
            teams: &self.teams,
        })
    }
}

/// Whether `policy` grants `capability` (one of [`ACCESS_CAPABILITIES`]) on `project`.
fn granted(policy: &Policy, who: Option<Who<'_>>, project: &str, capability: &str) -> bool {
    let check = |capability: Capability, project: Option<&str>| {
        allows_who(policy, who, project, &capability).unwrap_or(false)
    };
    let module = |name: &str| match name {
        "task" => Some(Module::Task),
        "memory" => Some(Module::Memory),
        "knowledge" => Some(Module::Knowledge),
        "ast" => Some(Module::Ast),
        "answer" => Some(Module::Answer),
        "mesh" => Some(Module::Mesh),
        _ => None,
    };
    match capability.split_once(':') {
        None if capability == "hub" => check(Capability::Hub, Some(project)),
        None if capability == "embeddings" => {
            check(Capability::Inference(ModelKind::Embeddings), None)
        }
        None if capability == "rerank" => check(Capability::Inference(ModelKind::Rerank), None),
        Some(("presence", "read")) => check(Capability::Presence(PresenceOp::Read), Some(project)),
        Some(("presence", "publish")) => {
            check(Capability::Presence(PresenceOp::Publish), Some(project))
        }
        Some(("s3", op)) => {
            let (Some(who), Ok(scope)) = (who, StorageScope::project(project, Module::Hub)) else {
                return false;
            };
            let Some(op) = StorageOperation::ALL.into_iter().find(|o| o.name() == op) else {
                return false;
            };
            storage_policy::evaluate(policy, who, &scope, "")
                .ok()
                .flatten()
                .is_some_and(|decision| !decision.access[op.index()].is_empty())
        }
        Some((name, action)) => match (module(name), action) {
            (Some(module), "read") => {
                check(Capability::Project(module, Action::Read), Some(project))
            }
            (Some(module), "write") => {
                check(Capability::Project(module, Action::Write), Some(project))
            }
            _ => false,
        },
        None => false,
    }
}

/// One capability: allowed or not, and the grants that give it on their own.
pub struct CapabilityAccess {
    pub capability: &'static str,
    pub allowed: bool,
    pub grants: Vec<String>,
}
/// What one principal may do on one project (`None`: a project no grant names).
pub struct EffectiveAccess {
    pub principal: AccessPrincipal,
    pub project: Option<String>,
    /// A `user:` principal that is a local user; others are evaluated by name only.
    pub known: bool,
    pub enabled: bool,
    pub capabilities: Vec<CapabilityAccess>,
}

/// One person or audience a removal reaches, and what they lose per project.
pub struct ImpactEntry {
    pub principal: AccessPrincipal,
    /// The person's name or username; empty for audiences.
    pub label: String,
    pub lost: Vec<(Option<String>, Vec<&'static str>)>,
}
pub struct GrantImpact {
    pub grant: String,
    pub affected: Vec<ImpactEntry>,
    /// People the grant reaches who keep every right through other grants.
    pub unaffected: usize,
}

fn not_found() -> Error {
    Error::not_found("grant_not_found", "The grant does not exist").on_field("id", "not_found")
}
fn invalid_project() -> Error {
    Error::invalid("invalid_project", "invalid project id").on_field("project", "invalid_project")
}

impl Control {
    /// The capabilities the signed-in caller holds on each of `projects`.
    pub async fn session_capabilities(
        &self,
        session: &crate::AdminSession,
        projects: &[String],
    ) -> Result<Vec<Vec<&'static str>>, Error> {
        let policy = self.policy().await?;
        let caller = Caller {
            anonymous: false,
            issuer: session.issuer.clone(),
            subject: session.subject.clone(),
            username: Some(session.username.clone()),
            organization: Some(session.organization.clone()),
            teams: session.teams.clone(),
        };
        let who = caller.who();
        Ok(projects
            .iter()
            .map(|project| {
                ACCESS_CAPABILITIES
                    .iter()
                    .copied()
                    .filter(|cap| granted(&policy, who, project, cap))
                    .collect()
            })
            .collect())
    }

    async fn snapshot_and_users(
        &self,
        users: bool,
    ) -> Result<(ResourceGrantSnapshot, Vec<LocalUserRow>), Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let snapshot = resource_grants::read(&mut tx).await?;
        let rows = if users {
            tx.all(&local_users::ALL, &[]).await?
        } else {
            Vec::new()
        };
        tx.commit().await?;
        let users = rows
            .into_iter()
            .map(local_users::decode)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((snapshot, users))
    }

    /// What `principal` may do on `project`, with the grants that give each capability.
    pub async fn effective_access(
        &self,
        principal: AccessPrincipal,
        project: Option<&str>,
    ) -> Result<EffectiveAccess, Error> {
        if project.is_some_and(|p| !crate::instance_registry::canonical_project_id(p)) {
            return Err(invalid_project());
        }
        let (snapshot, user) = match &principal {
            AccessPrincipal::User(name) => {
                let mut tx = self.db().read(self.deadline()).await?;
                let snapshot = resource_grants::read(&mut tx).await?;
                let user = local_users::read(&mut tx, Key::Username(name), false).await?;
                tx.commit().await?;
                (snapshot, user)
            }
            _ => (self.snapshot_and_users(false).await?.0, None),
        };
        let caller = user
            .as_ref()
            .map_or_else(|| Caller::of(&principal), Caller::local);
        let who = caller.who();
        let target = project.unwrap_or(OTHER_PROJECT);
        let policy = Policy::compile(&snapshot);
        let singles: Vec<_> = snapshot
            .rules()
            .iter()
            .map(|rule| {
                let one = snapshot.subset(|r| r.id() == rule.id());
                (rule.id().to_owned(), Policy::compile(&one))
            })
            .collect();
        let capabilities = ACCESS_CAPABILITIES
            .iter()
            .map(|&capability| CapabilityAccess {
                capability,
                allowed: granted(&policy, who, target, capability),
                grants: singles
                    .iter()
                    .filter(|(_, single)| granted(single, who, target, capability))
                    .map(|(id, _)| id.clone())
                    .collect(),
            })
            .collect();
        Ok(EffectiveAccess {
            known: user.is_some(),
            enabled: user.as_ref().is_none_or(|u| u.enabled),
            principal,
            project: project.map(str::to_owned),
            capabilities,
        })
    }

    /// Who loses which capabilities, per project, when grant `id` is removed. People and
    /// audiences who keep a capability through another grant do not lose it.
    pub async fn grant_impact(&self, id: &str) -> Result<GrantImpact, Error> {
        let (snapshot, users) = self.snapshot_and_users(true).await?;
        let rule = snapshot
            .rules()
            .iter()
            .find(|r| r.id() == id.trim())
            .ok_or_else(not_found)?;
        let before = Policy::compile(&snapshot);
        let after = Policy::compile(&snapshot.subset(|r| r.id() != rule.id()));
        let alone = Policy::compile(&snapshot.subset(|r| r.id() == rule.id()));
        let explicit: Vec<String> = rule
            .projects()
            .iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| p != "*")
            .collect();
        // Every project the rule reaches; `None` is any project no grant names.
        let projects: Vec<Option<String>> =
            if !explicit.is_empty() && explicit.len() == rule.projects().len() {
                explicit.into_iter().map(Some).collect()
            } else {
                let named: BTreeSet<String> = snapshot
                    .rules()
                    .iter()
                    .flat_map(|r| r.projects().iter().map(|p| p.trim().to_owned()))
                    .filter(|p| p != "*")
                    .collect();
                named.into_iter().map(Some).chain([None]).collect()
            };
        let lost_for = |caller: &Caller| {
            let who = caller.who();
            let mut lost = Vec::new();
            for project in &projects {
                let target = project.as_deref().unwrap_or(OTHER_PROJECT);
                let caps: Vec<&'static str> = ACCESS_CAPABILITIES
                    .iter()
                    .copied()
                    .filter(|cap| UNSCOPED.contains(cap) == project.is_none())
                    .filter(|cap| {
                        granted(&before, who, target, cap) && !granted(&after, who, target, cap)
                    })
                    .collect();
                if !caps.is_empty() {
                    lost.push((project.clone(), caps));
                }
            }
            lost
        };
        let reaches = |caller: &Caller| {
            let who = caller.who();
            projects.iter().any(|project| {
                let target = project.as_deref().unwrap_or(OTHER_PROJECT);
                ACCESS_CAPABILITIES
                    .iter()
                    .any(|cap| granted(&alone, who, target, cap))
            })
        };
        let mut affected = Vec::new();
        let mut unaffected = 0;
        for user in &users {
            let caller = Caller::local(user);
            if !reaches(&caller) {
                continue;
            }
            let lost = lost_for(&caller);
            if lost.is_empty() {
                unaffected += 1;
                continue;
            }
            affected.push(ImpactEntry {
                principal: AccessPrincipal::User(user.username.clone()),
                label: if user.name.is_empty() {
                    user.username.clone()
                } else {
                    user.name.clone()
                },
                lost,
            });
        }
        // The rule's own audience, for people the Broker has no local account for.
        for principal in AccessPrincipal::of_rule(rule.access_kind(), rule.principal()) {
            if matches!(&principal, AccessPrincipal::User(name) if users.iter().any(|u| &u.username == name))
            {
                continue;
            }
            let lost = lost_for(&Caller::of(&principal));
            if !lost.is_empty() {
                affected.push(ImpactEntry {
                    principal,
                    label: String::new(),
                    lost,
                });
            }
        }
        Ok(GrantImpact {
            grant: rule.id().to_owned(),
            affected,
            unaffected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_grants::snapshot_from_json;

    const A: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    fn rule(
        id: &str,
        access: &str,
        principal: &str,
        caps: &[&str],
        projects: &[&str],
    ) -> serde_json::Value {
        serde_json::json!({"id":id,"name":id,"access_kind":access,"principal":principal,"s3_route":"",
            "capabilities":caps,"projects":projects,"s3_operations":["read"],"s3_prefixes":[]})
    }
    fn policy(rules: Vec<serde_json::Value>) -> Policy {
        Policy::compile(&snapshot_from_json(1, &serde_json::Value::Array(rules)))
    }

    #[test]
    fn principals_parse_and_print() {
        for text in [
            "user:ana",
            "team:platform",
            "organization:acme",
            "subject:local|abc",
            "authenticated",
            "anonymous",
        ] {
            assert_eq!(AccessPrincipal::parse(text).unwrap().to_string(), text);
        }
        for bad in ["", "user:", "role:x", "user: ", "everyone"] {
            assert_eq!(
                AccessPrincipal::parse(bad).unwrap_err().code,
                "invalid_principal"
            );
        }
    }

    #[test]
    fn module_and_presence_rights_use_globs_but_hub_and_storage_are_exact() {
        let p = policy(vec![rule(
            "g",
            "team",
            "plat*",
            &["hub", "s3", "task:read", "presence:read"],
            &[A],
        )]);
        let team = Caller::of(&AccessPrincipal::Team("platform".into()));
        let who = team.who();
        assert!(granted(&p, who, A, "task:read"));
        assert!(granted(&p, who, A, "presence:read"));
        assert!(!granted(&p, who, A, "hub"));
        assert!(!granted(&p, who, A, "s3:read"));
        assert!(!granted(&p, who, OTHER_PROJECT, "task:read"));
        let exact = Caller::of(&AccessPrincipal::Team("plat*".into()));
        assert!(granted(&p, exact.who(), A, "hub"));
        assert!(granted(&p, exact.who(), A, "s3:read"));
        assert!(!granted(&p, exact.who(), A, "s3:write"));
    }

    #[test]
    fn answer_rights_are_their_own_module() {
        let p = policy(vec![rule(
            "g",
            "team",
            "plat*",
            &["answer:read", "*:write"],
            &[A],
        )]);
        // A glob audience: storage stays out, so `*:write` names exactly the module writes.
        let team = Caller::of(&AccessPrincipal::Team("platform".into()));
        let rights: Vec<_> = ACCESS_CAPABILITIES
            .iter()
            .filter(|cap| granted(&p, team.who(), A, cap))
            .collect();
        assert_eq!(
            rights,
            [
                &"answer:read",
                &"task:write",
                &"memory:write",
                &"knowledge:write",
                &"ast:write",
                &"answer:write"
            ]
        );
    }

    #[test]
    fn mesh_rights_are_their_own_module() {
        let p = policy(vec![rule("g", "team", "plat*", &["mesh:read"], &[A])]);
        let team = Caller::of(&AccessPrincipal::Team("platform".into()));
        let rights: Vec<_> = ACCESS_CAPABILITIES
            .iter()
            .filter(|cap| granted(&p, team.who(), A, cap))
            .collect();
        assert_eq!(rights, [&"mesh:read"]);
        assert!(!granted(&p, team.who(), OTHER_PROJECT, "mesh:read"));
    }

    #[test]
    fn anonymous_callers_get_hub_and_ai_only() {
        let p = policy(vec![rule(
            "g",
            "global",
            "",
            &["hub", "s3", "task:read", "embeddings"],
            &[],
        )]);
        let anonymous = Caller::of(&AccessPrincipal::Anonymous);
        let rights: Vec<_> = ACCESS_CAPABILITIES
            .iter()
            .filter(|cap| granted(&p, anonymous.who(), A, cap))
            .collect();
        assert_eq!(rights, [&"hub", &"embeddings"]);
    }
}
