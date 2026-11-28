//! Local bearer verification for the flows not yet on [`Control`](crate::Control).
use crate::{
    ControlError, PostgresControlStore, SqliteControlStore,
    db::Db,
    error::Error,
    local_bearer::{self, LocalUser},
};
use broker_security::CredentialDigester;
use broker_store::time::TimestampMicros;
use std::{
    fmt,
    num::NonZeroUsize,
    time::{Instant, SystemTime},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalBearerStateError {
    MalformedStored,
    Control(ControlError),
}
impl fmt::Display for LocalBearerStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedStored => f.write_str("malformed local bearer state"),
            Self::Control(error) => fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for LocalBearerStateError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalBearerVerificationError {
    Unauthenticated,
    State(LocalBearerStateError),
    Control(ControlError),
}
impl From<ControlError> for LocalBearerVerificationError {
    fn from(value: ControlError) -> Self {
        Self::Control(value)
    }
}
impl From<Error> for LocalBearerVerificationError {
    fn from(value: Error) -> Self {
        match value.code {
            "unauthenticated" => Self::Unauthenticated,
            "corrupt_row" => Self::State(LocalBearerStateError::MalformedStored),
            _ => Self::Control(value.into()),
        }
    }
}
impl fmt::Display for LocalBearerVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("local bearer authentication failed"),
            Self::State(error) => fmt::Display::fmt(error, f),
            Self::Control(error) => fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for LocalBearerVerificationError {}

/// A verified local bearer, as the administrative and model flows consume it.
pub struct VerifiedLocalBearer {
    user: LocalUser,
    verified_at: TimestampMicros,
    expires_mono: Instant,
}
broker_security::redacted!(VerifiedLocalBearer);
impl VerifiedLocalBearer {
    fn new(user: LocalUser) -> Result<Self, LocalBearerVerificationError> {
        let left = user
            .expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| LocalBearerVerificationError::Unauthenticated)?;
        Ok(Self {
            verified_at: TimestampMicros::try_from(SystemTime::now())
                .map_err(|_| ControlError::Clock)?,
            expires_mono: Instant::now() + left,
            user,
        })
    }
    pub fn current_local_user(&self) -> &LocalUser {
        &self.user
    }
    pub fn kind(&self) -> crate::LocalBearerKind {
        self.user.bearer
    }
    pub fn audience(&self) -> &str {
        &self.user.audience
    }
    pub fn scopes(&self) -> &[String] {
        &self.user.scopes
    }
    pub fn verified_at(&self) -> TimestampMicros {
        self.verified_at
    }
    pub fn authentication_expiry(&self) -> (SystemTime, Instant) {
        (self.user.expires_at, self.expires_mono)
    }
    pub fn auth_method(&self) -> &'static str {
        match self.user.bearer {
            crate::LocalBearerKind::Access => "local-token",
            crate::LocalBearerKind::ServiceCredential => "service-credential",
        }
    }
    /// Fails once the bearer has expired; otherwise records `now` as the last check.
    pub(crate) fn finish(&mut self, now: i64) -> Result<(), LocalBearerVerificationError> {
        if SystemTime::now() >= self.user.expires_at || Instant::now() >= self.expires_mono {
            return Err(LocalBearerVerificationError::Unauthenticated);
        }
        self.verified_at = TimestampMicros::new(now).map_err(|_| ControlError::Clock)?;
        Ok(())
    }
}

/// Verifies raw local bearers of one audience against the current database state.
pub struct LocalBearerVerifier<'a> {
    db: &'a Db,
    digester: &'a CredentialDigester,
    audience: &'a str,
}
broker_security::redacted!(LocalBearerVerifier<'_>);
impl LocalBearerVerifier<'_> {
    pub async fn verify(
        &self,
        raw: &str,
        required_scopes: &[String],
        deadline: Instant,
    ) -> Result<VerifiedLocalBearer, LocalBearerVerificationError> {
        let kind = local_bearer::kind(raw).ok_or(LocalBearerVerificationError::Unauthenticated)?;
        let user = local_bearer::verify(
            self.db,
            self.digester,
            kind,
            raw,
            self.audience,
            required_scopes,
            deadline,
        )
        .await?;
        VerifiedLocalBearer::new(user)
    }
}
impl PostgresControlStore {
    pub fn local_bearer_verifier<'a>(
        &'a self,
        audience: &'a str,
        _json_bytes: NonZeroUsize,
    ) -> Result<LocalBearerVerifier<'a>, LocalBearerVerificationError> {
        Ok(LocalBearerVerifier {
            db: self.db(),
            digester: self.digester(),
            audience,
        })
    }
}
impl SqliteControlStore {
    pub fn local_bearer_verifier<'a>(
        &'a self,
        audience: &'a str,
        _json_bytes: NonZeroUsize,
    ) -> Result<LocalBearerVerifier<'a>, LocalBearerVerificationError> {
        Ok(LocalBearerVerifier {
            db: self.db(),
            digester: self.digester(),
            audience,
        })
    }
}
