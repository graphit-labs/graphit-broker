use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use std::{borrow::Cow, fmt};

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

/// The input field a validation failure concerns, and why, as stable machine words.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct FieldError {
    pub field: &'static str,
    pub reason: &'static str,
}

/// A failure with a stable machine `code` and a human `message`. Neither ever carries SQL,
/// driver text, credentials or caller input. `status` overrides the kind's status only where
/// HTTP itself requires another (413 for an oversized body, 405 for an unserved method).
/// `field` names the rejected input of a validation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub message: Cow<'static, str>,
    pub status: Option<StatusCode>,
    /// Boxed: most errors carry none, and `Result<_, Error>` stays small.
    pub field: Option<Box<FieldError>>,
}
impl Error {
    pub fn new(kind: ErrorKind, code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            status: None,
            field: None,
        }
    }
    /// Names the input `field` that failed validation and the `reason`.
    pub fn on_field(mut self, field: &'static str, reason: &'static str) -> Self {
        self.field = Some(Box::new(FieldError { field, reason }));
        self
    }
    /// The same error with another human message.
    pub fn saying(mut self, message: impl Into<Cow<'static, str>>) -> Self {
        self.message = message.into();
        self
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
    /// A required resource (entropy, a provider's keys, a stored flow) is missing right now.
    pub fn temporarily_unavailable() -> Self {
        Self::unavailable("unavailable", "temporarily unavailable")
    }
    pub fn configuration() -> Self {
        Self::internal("configuration", "invalid broker configuration")
    }
    pub fn clock() -> Self {
        Self::internal("clock", "invalid system clock")
    }
    /// A sign-in flow or its stored state has passed its expiry.
    pub fn expired() -> Self {
        Self::invalid("expired", "the sign-in flow expired")
    }
    pub fn invalid_flow() -> Self {
        Self::invalid("invalid_flow", "invalid sign-in flow")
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
/// The `error` member of a JSON error body.
#[derive(Serialize)]
pub struct Detail<'a> {
    pub code: &'a str,
    pub message: &'a str,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldError>,
}
impl Error {
    pub fn detail(&self) -> Detail<'_> {
        Detail {
            code: self.code,
            message: &self.message,
            field: self.field.as_deref().copied(),
        }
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
        struct Body<'a> {
            error: Detail<'a>,
        }
        let status = self.status();
        let mut response = (
            status,
            Json(Body {
                error: self.detail(),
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
        let response = Error::invalid("invalid_grant", "bad")
            .on_field("s3_route", "unknown_route")
            .into_response();
        assert_eq!(
            body(response).await,
            serde_json::json!({"error":{"code":"invalid_grant","message":"bad","field":"s3_route","reason":"unknown_route"}})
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
            (Error::deadline(), 503),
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
