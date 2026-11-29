use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use std::{borrow::Cow, fmt};

/// Public failures contain no driver errors, addresses, credentials or SQL values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    InvalidRole,
    InvalidIdentity,
    CorruptIdentity,
    CorruptRbac,
    IdentityLimitExceeded,
    SessionUnavailable,
    SessionExpired,
    InvalidSession,
    CorruptSession,
    SessionExists,
    Configuration,
    Connection,
    SchemaRejected,
    Storage,
    FlowExists,
    Unavailable,
    Expired,
    CorruptFlow,
    InvalidFlow,
    Clock,
    Deadline,
    Closed,
    OutcomeUncertain,
    PrivateFile,
}
impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRole => "invalid system role definition",
            Self::InvalidIdentity => "invalid local identity reference",
            Self::CorruptIdentity => "corrupt local identity metadata",
            Self::CorruptRbac => "corrupt system role metadata",
            Self::IdentityLimitExceeded => "local identity read limit exceeded",
            Self::SessionUnavailable => "administrative session unavailable",
            Self::SessionExpired => "administrative session expired",
            Self::InvalidSession => "invalid administrative session",
            Self::CorruptSession => "corrupt administrative session",
            Self::SessionExists => "administrative session already exists",
            Self::PrivateFile => "broker private file access rejected",
            Self::Configuration => "invalid explicit broker persistence configuration",
            Self::Connection => "broker persistence connection failed",
            Self::SchemaRejected => "database schema is newer than this broker or not recognised",
            Self::Storage => "broker persistence failed",
            Self::FlowExists => "login flow already exists",
            Self::Unavailable => "login flow unavailable",
            Self::Expired => "login flow expired",
            Self::CorruptFlow => "stored login flow is invalid",
            Self::InvalidFlow => "invalid login flow input",
            Self::Clock => "invalid system clock",
            Self::Deadline => "broker persistence deadline exceeded",
            Self::Closed => "broker persistence is closed",
            Self::OutcomeUncertain => "transaction outcome uncertain; do not replay automatically",
        })
    }
}
impl std::error::Error for ControlError {}

/// The seven failure kinds every Broker response maps to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict,
    Invalid,
    Unavailable,
    Internal,
}
impl ErrorKind {
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// A failure with a stable machine `code` and a human `message`. Neither ever carries SQL,
/// driver text, credentials or caller input. `status` overrides the kind's default status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub message: Cow<'static, str>,
    pub status: Option<StatusCode>,
}
impl Error {
    pub fn new(kind: ErrorKind, code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            status: None,
        }
    }
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }
    pub fn status(&self) -> StatusCode {
        self.status.unwrap_or(self.kind.status())
    }
    pub fn unauthenticated(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Unauthenticated, code, message)
    }
    pub fn forbidden(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Forbidden, code, message)
    }
    pub fn not_found(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::NotFound, code, message)
    }
    pub fn conflict(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Conflict, code, message)
    }
    pub fn invalid(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Invalid, code, message)
    }
    pub fn unavailable(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Unavailable, code, message)
    }
    pub fn internal(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Internal, code, message)
    }
    /// The operation ran out of time before any commit was sent; nothing was written.
    pub fn deadline() -> Self {
        Self::unavailable("deadline", "operation deadline exceeded")
            .with_status(StatusCode::GATEWAY_TIMEOUT)
    }
    /// A commit was sent but its result is unknown; do not replay automatically.
    pub fn outcome_uncertain() -> Self {
        Self::unavailable(
            "outcome_uncertain",
            "transaction outcome uncertain; do not replay automatically",
        )
    }
    pub fn closed() -> Self {
        Self::unavailable("closed", "broker persistence is closed")
    }
    pub fn storage() -> Self {
        Self::unavailable("storage", "broker persistence failed")
    }
    /// A unique or primary key already holds the value.
    pub fn duplicate() -> Self {
        Self::conflict("duplicate", "the record already exists")
    }
    /// Names the step that failed when the cause is a generic persistence or stored-data
    /// failure. Deadline, closed, uncertain and caller errors keep their own codes.
    pub fn context(self, code: &'static str) -> Self {
        match self.code {
            "storage" | "corrupt_row" | "connection" => {
                Self::unavailable(code, "the operation is temporarily unavailable")
            }
            _ => self,
        }
    }
    /// No valid credential was presented.
    pub fn unauthorized() -> Self {
        Self::unauthenticated("unauthenticated", "authentication required")
    }
    /// The caller is authenticated but the current grants do not allow the operation.
    pub fn denied() -> Self {
        Self::forbidden("forbidden", "access denied")
    }
    /// The RFC 6749 §5.2 body: `{"error": code, "error_description": message}`.
    pub fn oauth(&self) -> Response {
        #[derive(Serialize)]
        struct Body<'a> {
            error: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            error_description: &'a str,
        }
        let mut response = (
            self.status(),
            Json(Body {
                error: self.code,
                error_description: &self.message,
            }),
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Detail<'a> {
            code: &'a str,
            message: &'a str,
        }
        #[derive(Serialize)]
        struct Body<'a> {
            error: Detail<'a>,
        }
        let status = self.status();
        let mut response = (
            status,
            Json(Body {
                error: Detail {
                    code: self.code,
                    message: &self.message,
                },
            }),
        )
            .into_response();
        let challenge = match (status, self.code) {
            (StatusCode::UNAUTHORIZED, _) => Some("Bearer"),
            (StatusCode::FORBIDDEN, "insufficient_scope") => {
                Some("Bearer error=\"insufficient_scope\"")
            }
            _ => None,
        };
        if let Some(challenge) = challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

/// The shared failure for the flows that still speak `ControlError`.
impl From<ControlError> for Error {
    fn from(error: ControlError) -> Self {
        match error {
            ControlError::Deadline => Self::deadline(),
            ControlError::OutcomeUncertain => Self::outcome_uncertain(),
            ControlError::Closed => Self::closed(),
            ControlError::Clock => Self::internal("clock", "invalid system clock"),
            ControlError::Configuration => {
                Self::internal("configuration", "invalid broker configuration")
            }
            ControlError::Connection => {
                Self::unavailable("connection", "database connection failed")
            }
            _ => Self::storage(),
        }
    }
}

/// Bridges the new database layer to the stores that still speak `ControlError`.
impl From<Error> for ControlError {
    fn from(error: Error) -> Self {
        match error.code {
            "deadline" => Self::Deadline,
            "outcome_uncertain" => Self::OutcomeUncertain,
            "closed" => Self::Closed,
            "connection" => Self::Connection,
            "configuration" => Self::Configuration,
            "clock" => Self::Clock,
            "private_file" => Self::PrivateFile,
            "schema_too_new" | "schema_unsupported" => Self::SchemaRejected,
            _ => Self::Storage,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    async fn body(response: Response) -> serde_json::Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn responses_carry_status_body_and_challenges() {
        let response = Error::unauthenticated("unauthenticated", "sign in").into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(
            body(response).await,
            serde_json::json!({"error":{"code":"unauthenticated","message":"sign in"}})
        );
        let response = Error::forbidden("insufficient_scope", "scope").into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "Bearer error=\"insufficient_scope\""
        );
        let response = Error::forbidden("forbidden", "no").into_response();
        assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
        for (error, status) in [
            (Error::not_found("x", ""), 404),
            (Error::duplicate(), 409),
            (Error::invalid("x", ""), 400),
            (Error::storage(), 503),
            (Error::outcome_uncertain(), 503),
            (Error::internal("x", ""), 500),
            (Error::deadline(), 504),
            (
                Error::unavailable("upstream_credentials", "").with_status(StatusCode::BAD_GATEWAY),
                502,
            ),
            (
                Error::invalid("body_too_large", "").with_status(StatusCode::PAYLOAD_TOO_LARGE),
                413,
            ),
        ] {
            assert_eq!(error.into_response().status().as_u16(), status);
        }
    }

    #[tokio::test]
    async fn oauth_body_follows_rfc6749() {
        let response = Error::invalid("invalid_grant", "expired code").oauth();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            body(response).await,
            serde_json::json!({"error":"invalid_grant","error_description":"expired code"})
        );
        let response = Error::invalid("invalid_request", "").oauth();
        assert_eq!(
            body(response).await,
            serde_json::json!({"error":"invalid_request"})
        );
    }
}
