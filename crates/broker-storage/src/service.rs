//! Closed, configured storage issuance from the current private SQL grant.
use crate::{AwsStorageIssuer, IssuedStorageCredentials, StorageIssueError};
use broker_control::AuthorizedStorageGrant;
use std::{collections::BTreeMap, fmt};

/// Server-owned issuers. No request field can introduce another implementation.
pub struct StorageCredentialsService {
    routes: BTreeMap<String, usize>,
    issuers: Vec<AwsStorageIssuer>,
}

impl fmt::Debug for StorageCredentialsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StorageCredentialsService([REDACTED])")
    }
}

impl StorageCredentialsService {
    pub fn new(issuers: Vec<AwsStorageIssuer>) -> Result<Self, StorageIssueError> {
        if issuers.is_empty() {
            return Err(StorageIssueError::InvalidConfiguration);
        }
        let mut routes = BTreeMap::new();
        for (index, issuer) in issuers.iter().enumerate() {
            for name in issuer.route_names() {
                if routes.insert(name.to_owned(), index).is_some() {
                    return Err(StorageIssueError::InvalidConfiguration);
                }
            }
        }
        Ok(Self { routes, issuers })
    }

    pub(crate) fn issuer(&self, route: &str) -> Option<&AwsStorageIssuer> {
        self.routes.get(route).map(|index| &self.issuers[*index])
    }

    /// Select only the route in the actual SQL grant; never retry another issuer.
    pub async fn issue(
        &self,
        grant: &AuthorizedStorageGrant<'_>,
    ) -> Result<IssuedStorageCredentials, StorageIssueError> {
        grant.check()?;
        let result = match self.issuer(grant.route()) {
            Some(issuer) => issuer.issue(grant).await,
            None => Err(StorageIssueError::RouteUnavailable),
        };
        grant.check()?;
        result
    }
}
