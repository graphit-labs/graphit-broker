//! Storage scopes and the per-operation prefix grants issued for them.
use crate::{
    Control, Module, Principal, error::Error, instance_registry::canonical_project_id,
    resource_policy::Who, storage_policy,
};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime};

/// The storage a caller asks for. A scope is data; only the policy grants access to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageScope {
    Project {
        project_id: String,
        module: Module,
    },
    /// The caller's own corpus of a user-scoped module (Memory or Answer) for one installation.
    UserCorpus {
        installation_id: String,
        module: Module,
    },
    GlobalHub,
}
fn invalid_scope() -> Error {
    Error::invalid("invalid_scope", "invalid storage scope")
}
impl StorageScope {
    pub fn project(project_id: &str, module: Module) -> Result<Self, Error> {
        let scope = Self::Project {
            project_id: project_id.into(),
            module,
        };
        scope.validate()?;
        Ok(scope)
    }
    /// The caller's own `module` corpus; only Memory and Answer have one.
    pub fn user_corpus(installation_id: &str, module: Module) -> Result<Self, Error> {
        let scope = Self::UserCorpus {
            installation_id: installation_id.into(),
            module,
        };
        scope.validate()?;
        Ok(scope)
    }
    /// Identifiers become storage path segments, so they are checked before any use.
    pub fn validate(&self) -> Result<(), Error> {
        let valid = match self {
            // The mesh lives in the database: it has no storage of its own.
            Self::Project { project_id, module } => {
                canonical_project_id(project_id) && *module != Module::Mesh
            }
            Self::UserCorpus {
                installation_id,
                module,
            } => {
                let bytes = installation_id.as_bytes();
                (1..=128).contains(&bytes.len())
                    && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
                    && matches!(module, Module::Memory | Module::Answer)
            }
            Self::GlobalHub => true,
        };
        if valid { Ok(()) } else { Err(invalid_scope()) }
    }
    pub(crate) fn is_global_hub(&self) -> bool {
        matches!(self, Self::GlobalHub)
    }
    pub fn project_id(&self) -> Option<&str> {
        match self {
            Self::Project { project_id, .. } => Some(project_id),
            _ => None,
        }
    }
    pub fn installation_id(&self) -> Option<&str> {
        match self {
            Self::UserCorpus {
                installation_id, ..
            } => Some(installation_id),
            _ => None,
        }
    }
    pub fn module(&self) -> Module {
        match self {
            Self::Project { module, .. } => *module,
            Self::UserCorpus { module, .. } => *module,
            Self::GlobalHub => Module::Hub,
        }
    }
    pub(crate) fn roots(&self, who: Who<'_>) -> Vec<String> {
        match self {
            Self::GlobalHub => vec![
                "v1/hub/global/registry".into(),
                "v1/hub/global/rules".into(),
            ],
            Self::Project {
                project_id,
                module: Module::Hub,
            } => vec![
                format!("v1/projects/{project_id}/registry"),
                format!("v1/projects/{project_id}/artifacts"),
                format!("v1/projects/{project_id}/hub/metadata"),
                format!("v1/projects/{project_id}/hub/events"),
            ],
            Self::Project { project_id, module } => vec![format!(
                "v1/projects/{project_id}/corpora/{}",
                module.as_str(),
            )],
            Self::UserCorpus {
                installation_id,
                module,
            } => vec![format!(
                "v1/installations/{installation_id}/users/{}/corpora/{}",
                user_namespace(who.issuer, who.subject),
                module.as_str(),
            )],
        }
    }
}
fn user_namespace(issuer: &str, subject: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"graphit-user-namespace-v1\0");
    for part in [issuer, subject] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageOperation {
    Read,
    Write,
    Publish,
    Delete,
}
impl StorageOperation {
    pub const ALL: [Self; 4] = [Self::Read, Self::Write, Self::Publish, Self::Delete];
    pub(crate) fn index(self) -> usize {
        self as usize
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Publish => "publish",
            Self::Delete => "delete",
        }
    }
}

/// What the current grants allow under one scope: a route and the prefixes per operation.
/// It holds no credential and stops being usable when its deadline passes or the caller's
/// authentication expires.
pub struct StorageGrant {
    pub scope: StorageScope,
    pub route: String,
    pub revision: i64,
    /// `issuer|subject` of the caller.
    pub subject: String,
    access: [Vec<String>; 4],
    deadline: Instant,
    expires_at: SystemTime,
}
broker_security::redacted!(StorageGrant);
impl StorageGrant {
    pub fn prefixes(&self, op: StorageOperation) -> &[String] {
        &self.access[op.index()]
    }
    /// The end of the request that obtained this grant.
    pub fn request_deadline(&self) -> Instant {
        self.deadline
    }
    pub fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            return Err(Error::deadline());
        }
        if SystemTime::now() >= self.expires_at {
            return Err(Error::unauthorized());
        }
        Ok(())
    }
}

impl Control {
    /// The storage the current grants give the caller under `scope`; Forbidden when none.
    pub async fn storage_grant(
        &self,
        principal: &Principal,
        scope: &StorageScope,
        default_route: &str,
    ) -> Result<StorageGrant, Error> {
        scope.validate()?;
        let policy = self.policy().await?;
        let decision = storage_policy::evaluate(&policy, principal.who(), scope, default_route)?
            .ok_or_else(Error::denied)?;
        let grant = StorageGrant {
            scope: scope.clone(),
            route: decision.route,
            revision: policy.revision(),
            subject: principal.canonical_subject(),
            access: decision.access,
            deadline: self.deadline(),
            expires_at: principal.expires_at(),
        };
        grant.check()?;
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_mesh_has_no_storage_scope() {
        const PROJECT: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
        assert!(StorageScope::project(PROJECT, Module::Answer).is_ok());
        assert_eq!(
            StorageScope::project(PROJECT, Module::Mesh)
                .unwrap_err()
                .code,
            "invalid_scope"
        );
    }
}
