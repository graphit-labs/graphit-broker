//! Hub discovery observations over the explicit SQL identity ingress.
use super::{HttpFailure, authentication_failure, bearer, control_failure};
use axum::http::{HeaderMap, StatusCode, header};
use broker_control::{
    BrokerAccessError, BrokerAccessVerifier, HubAccessError, HubAccessResolution,
    LocalBearerStateError, LocalBearerVerificationError, PostgresControlStore,
    ResourceGrantReadError, SqliteControlStore,
};
use headers::{Authorization, authorization::Bearer};
use std::{
    fmt,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubAccessHttpConfigurationError;
impl fmt::Display for HubAccessHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Hub access HTTP configuration")
    }
}
impl std::error::Error for HubAccessHttpConfigurationError {}
pub(crate) fn optional_bearer(
    headers: &HeaderMap,
) -> Result<Option<Authorization<Bearer>>, HttpFailure> {
    let values = headers.get_all(header::AUTHORIZATION);
    let mut iter = values.iter();
    let Some(value) = iter.next() else {
        return Ok(None);
    };
    // Duplicates are ambiguous even when every value is empty.
    if iter.next().is_some() {
        return Err(HttpFailure::unauthenticated());
    }
    if value
        .to_str()
        .map_err(|_| HttpFailure::unauthenticated())?
        .trim()
        .is_empty()
    {
        return Ok(None);
    }
    bearer(headers).map(Some)
}
pub(crate) fn deadline(timeout: Duration) -> Result<Instant, HttpFailure> {
    Instant::now().checked_add(timeout).ok_or_else(|| {
        HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, "authorization_unavailable")
    })
}
pub(crate) fn failure(error: HubAccessError) -> HttpFailure {
    match error {
        HubAccessError::Authentication(
            BrokerAccessError::InvalidToken | BrokerAccessError::Expired,
        ) => HttpFailure::unauthenticated(),
        HubAccessError::Authentication(BrokerAccessError::InsufficientScope) => {
            HttpFailure::new(StatusCode::FORBIDDEN, "insufficient_scope")
        }
        HubAccessError::Authentication(BrokerAccessError::InvalidConfiguration) => {
            HttpFailure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_unavailable",
            )
        }
        HubAccessError::Authentication(BrokerAccessError::Deadline) => {
            HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline")
        }
        HubAccessError::LocalAuthentication(LocalBearerVerificationError::Control(error))
        | HubAccessError::LocalAuthentication(LocalBearerVerificationError::State(
            LocalBearerStateError::Control(error),
        )) => control_failure(error, "authorization_unavailable"),
        HubAccessError::LocalAuthentication(error) => authentication_failure(error),
        HubAccessError::Control(error)
        | HubAccessError::Grants(ResourceGrantReadError::Control(error)) => {
            control_failure(error, "authorization_unavailable")
        }
        HubAccessError::InvalidPolicy | HubAccessError::Grants(_) => {
            HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, "authorization_unavailable")
        }
    }
}

// Physical storage is selected by the factory, never by request claims.
pub(super) enum HubStore {
    Postgres(Arc<PostgresControlStore>),
    Sqlite(Arc<SqliteControlStore>),
}
impl HubStore {
    pub(super) fn validate_broker(
        &self,
        verifier: &BrokerAccessVerifier,
        cap: NonZeroUsize,
    ) -> Result<(), HubAccessHttpConfigurationError> {
        match self {
            Self::Postgres(store) => store.broker_hub_access_resolver(verifier, cap).map(|_| ()),
            Self::Sqlite(store) => store.broker_hub_access_resolver(verifier, cap).map(|_| ()),
        }
        .map_err(|_| HubAccessHttpConfigurationError)
    }
    pub(super) fn validate_local(
        &self,
        audience: &str,
        identity_cap: NonZeroUsize,
        grants_cap: NonZeroUsize,
    ) -> Result<(), HubAccessHttpConfigurationError> {
        match self {
            Self::Postgres(store) => store
                .local_hub_access_resolver(audience, identity_cap, grants_cap)
                .map(|_| ()),
            Self::Sqlite(store) => store
                .local_hub_access_resolver(audience, identity_cap, grants_cap)
                .map(|_| ()),
        }
        .map_err(|_| HubAccessHttpConfigurationError)
    }
    pub(super) async fn resolve_broker<'a>(
        &'a self,
        verifier: &'a BrokerAccessVerifier,
        cap: NonZeroUsize,
        raw: Option<&str>,
        end: Instant,
    ) -> Result<HubAccessResolution<'a>, HubAccessError> {
        match self {
            Self::Postgres(store) => {
                store
                    .broker_hub_access_resolver(verifier, cap)?
                    .resolve(raw, end)
                    .await
            }
            Self::Sqlite(store) => {
                store
                    .broker_hub_access_resolver(verifier, cap)?
                    .resolve(raw, end)
                    .await
            }
        }
    }
    pub(super) async fn resolve_local(
        &self,
        audience: &str,
        identity_cap: NonZeroUsize,
        grants_cap: NonZeroUsize,
        raw: Option<&str>,
        end: Instant,
    ) -> Result<HubAccessResolution<'static>, HubAccessError> {
        match self {
            Self::Postgres(store) => {
                store
                    .local_hub_access_resolver(audience, identity_cap, grants_cap)?
                    .resolve(raw, end)
                    .await
            }
            Self::Sqlite(store) => {
                store
                    .local_hub_access_resolver(audience, identity_cap, grants_cap)?
                    .resolve(raw, end)
                    .await
            }
        }
    }
}
