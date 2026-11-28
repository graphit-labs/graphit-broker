//! Hub discovery: which projects a caller (or an anonymous one) may find, and where.
use crate::{Control, HubProjectSelector, Principal, error::Error, resource_policy::Policy};
use std::{collections::BTreeSet, time::SystemTime};

/// A route serving Hub metadata for some projects (no list: every project).
struct CatalogRoute {
    route: String,
    projects: Vec<String>,
}

/// What the current grants let one caller discover. It grants no storage access.
pub struct HubAccess {
    revision: i64,
    subject: String,
    selectors: Vec<HubProjectSelector>,
    routes: Vec<CatalogRoute>,
    expires_at: Option<SystemTime>,
}
broker_security::redacted!(HubAccess);
impl HubAccess {
    fn new(policy: &Policy, principal: Option<&Principal>) -> Result<Self, Error> {
        let who = principal.map(Principal::who);
        Ok(Self {
            revision: policy.revision(),
            subject: principal.map_or_else(
                || "anonymous|anonymous".to_owned(),
                Principal::canonical_subject,
            ),
            selectors: policy.hub_selectors(who)?,
            routes: policy
                .hub_matches(who)?
                .map(|(_, rule)| CatalogRoute {
                    route: rule.route.clone(),
                    projects: rule.projects.clone(),
                })
                .collect(),
            expires_at: principal.map(Principal::expires_at),
        })
    }
    pub fn authorization_revision(&self) -> String {
        self.revision.to_string()
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn selectors(&self) -> &[HubProjectSelector] {
        &self.selectors
    }
    /// Fails once the caller's authentication has expired.
    pub fn check(&self) -> Result<(), Error> {
        if self.expires_at.is_some_and(|at| SystemTime::now() >= at) {
            return Err(Error::unauthorized());
        }
        Ok(())
    }
    fn route<'a>(&'a self, rule: &'a CatalogRoute, default: &'a str) -> &'a str {
        if rule.route.is_empty() {
            default
        } else {
            &rule.route
        }
    }
    /// The single route serving `project`, if any grant covers it.
    pub fn catalog_route<'a>(
        &'a self,
        project: &str,
        default: &'a str,
    ) -> Result<Option<&'a str>, Error> {
        let mut selected = None;
        for rule in &self.routes {
            if rule.projects.is_empty() || rule.projects.iter().any(|id| id == "*" || id == project)
            {
                let route = self.route(rule, default);
                if selected.is_some_and(|old| old != route) {
                    return Err(Error::forbidden(
                        "conflicting_routes",
                        "grants select more than one storage route",
                    ));
                }
                selected = Some(route);
            }
        }
        Ok(selected)
    }
    /// Every route the caller may discover through, sorted and distinct.
    pub fn catalog_routes(&self, default: &str) -> Vec<String> {
        self.routes
            .iter()
            .map(|r| self.route(r, default).to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    /// Whether some grant opens every project on `route`.
    pub fn catalog_route_all(&self, route: &str, default: &str) -> bool {
        self.routes.iter().any(|r| {
            self.route(r, default) == route
                && (r.projects.is_empty() || r.projects.iter().any(|p| p == "*"))
        })
    }
}

impl Control {
    /// What the current grants let the caller (or an anonymous caller) discover in the Hub.
    pub async fn hub_access(&self, principal: Option<&Principal>) -> Result<HubAccess, Error> {
        let policy = self.policy().await?;
        HubAccess::new(&policy, principal)
    }
}
