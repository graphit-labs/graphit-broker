//! Why a storage read failed, in categories an operator can act on, never the provider's
//! message: those can name accounts, principals and keys.
use aws_credential_types::provider::error::CredentialsError;
use aws_sdk_sts::{
    config::http::HttpResponse,
    error::{ProvideErrorMetadata, SdkError},
    operation::assume_role::AssumeRoleError,
};
use object_store::client::{HttpError, HttpErrorKind};
use serde::Serialize;
use std::{error::Error as StdError, fmt, time::Duration};

/// The `store` an object-store error names when the catalog's credentials failed.
pub(crate) const CATALOG_CREDENTIALS: &str = "Hub catalog credentials";
/// How long one category of failure on one route stays out of the log after it is logged.
const LOG_INTERVAL: Duration = Duration::from_secs(300);

/// What went wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    /// The provider refused the request (`AccessDenied`).
    Forbidden,
    /// The identity is missing, invalid or expired.
    Credentials,
    /// The provider did not answer in time.
    Timeout,
    /// The provider could not be reached.
    Network,
    /// The provider rejected the route's settings (policy, region).
    Configuration,
    /// Anything else the provider answered.
    Unavailable,
}
/// Where it went wrong: obtaining the role's session or reading the bucket with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultStage {
    AssumeRole,
    Read,
}
/// A categorized storage failure, with the provider's error code and HTTP status when known.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct StorageFault {
    pub kind: FaultKind,
    pub stage: FaultStage,
    /// The provider's error code (`AccessDenied`, `ExpiredToken`), letters only.
    pub code: Option<String>,
    pub status: Option<u16>,
}
impl fmt::Display for StorageFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} during {:?}", self.kind, self.stage)?;
        if let Some(code) = &self.code {
            write!(f, " ({code})")?;
        }
        Ok(())
    }
}
impl StdError for StorageFault {}

/// Keeps only a code-shaped value: an error code never carries a secret, free text might.
fn code(value: Option<&str>) -> Option<String> {
    value
        .filter(|c| {
            !c.is_empty()
                && c.len() <= 64
                && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
        .map(str::to_owned)
}
fn chain<'a>(
    error: &'a (dyn StdError + 'static),
) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    std::iter::successors(Some(error), |&e| e.source())
}
fn credentials_in(error: &(dyn StdError + 'static)) -> bool {
    chain(error).any(|e| e.is::<CredentialsError>())
}
/// The kind of an STS service error code.
fn sts_code_kind(code: &str) -> FaultKind {
    match code {
        "AccessDenied" | "AccessDeniedException" => FaultKind::Forbidden,
        "ExpiredToken"
        | "ExpiredTokenException"
        | "InvalidClientTokenId"
        | "InvalidAccessKeyId"
        | "SignatureDoesNotMatch"
        | "IncompleteSignature"
        | "InvalidToken"
        | "MissingAuthenticationToken" => FaultKind::Credentials,
        "MalformedPolicyDocument"
        | "MalformedPolicyDocumentException"
        | "PackedPolicyTooLarge"
        | "PackedPolicyTooLargeException"
        | "RegionDisabledException"
        | "ValidationError" => FaultKind::Configuration,
        _ => FaultKind::Unavailable,
    }
}

impl StorageFault {
    pub(crate) fn new(kind: FaultKind, stage: FaultStage) -> Self {
        Self {
            kind,
            stage,
            code: None,
            status: None,
        }
    }
    /// An STS AssumeRole call that failed, as both client issuance and the catalog make it.
    pub(crate) fn assume_role(error: &SdkError<AssumeRoleError, HttpResponse>) -> Self {
        let mut fault = Self::new(FaultKind::Unavailable, FaultStage::AssumeRole);
        fault.kind = match error {
            SdkError::TimeoutError(_) => FaultKind::Timeout,
            SdkError::ServiceError(context) => {
                fault.code = code(context.err().code());
                fault.status = Some(context.raw().status().as_u16());
                fault
                    .code
                    .as_deref()
                    .map_or(FaultKind::Unavailable, sts_code_kind)
            }
            SdkError::DispatchFailure(failure) if failure.is_timeout() => FaultKind::Timeout,
            other if credentials_in(other) => FaultKind::Credentials,
            SdkError::DispatchFailure(_) => FaultKind::Network,
            SdkError::ConstructionFailure(_) => FaultKind::Configuration,
            _ => FaultKind::Unavailable,
        };
        fault
    }
    /// A failed bucket read; a failure of the catalog's own credentials keeps its category.
    pub(crate) fn read(error: &object_store::Error) -> Self {
        if let object_store::Error::Generic {
            store: CATALOG_CREDENTIALS,
            source,
        } = error
            && let Some(fault) = source.downcast_ref::<StorageFault>()
        {
            return fault.clone();
        }
        let mut fault = Self::new(FaultKind::Unavailable, FaultStage::Read);
        let mut http = None;
        for e in chain(error) {
            if let Some(e) = e.downcast_ref::<HttpError>() {
                http = Some(e.kind());
            }
            // The S3 error document is only in the error's text; its code is a hint.
            if fault.code.is_none() {
                let text = e.to_string();
                fault.code = code(text.find("<Code>").and_then(|start| {
                    let rest = &text[start + "<Code>".len()..];
                    Some(&rest[..rest.find("</Code>")?])
                }));
            }
        }
        fault.kind = match error {
            _ if fault.code.as_deref().map(sts_code_kind) == Some(FaultKind::Credentials) => {
                FaultKind::Credentials
            }
            object_store::Error::PermissionDenied { .. } => {
                fault.status = Some(403);
                FaultKind::Forbidden
            }
            object_store::Error::Unauthenticated { .. } => {
                fault.status = Some(401);
                FaultKind::Credentials
            }
            _ if fault.code.as_deref() == Some("AccessDenied") => FaultKind::Forbidden,
            _ => match http {
                Some(HttpErrorKind::Timeout) => FaultKind::Timeout,
                Some(
                    HttpErrorKind::Connect | HttpErrorKind::Request | HttpErrorKind::Interrupted,
                ) => FaultKind::Network,
                _ => FaultKind::Unavailable,
            },
        };
        fault
    }
}

/// Logs a route's storage failures at warn, each category at most once per [`LOG_INTERVAL`].
pub(crate) struct FaultLog(moka::sync::Cache<(String, FaultKind, FaultStage), ()>);
impl Default for FaultLog {
    fn default() -> Self {
        Self(
            moka::sync::Cache::builder()
                .max_capacity(1024)
                .time_to_live(LOG_INTERVAL)
                .build(),
        )
    }
}
impl FaultLog {
    /// Whether this failure was logged now (false while the same category is muted).
    pub(crate) fn record(&self, route: &str, fault: &StorageFault) -> bool {
        let entry = self
            .0
            .entry((route.to_owned(), fault.kind, fault.stage))
            .or_insert(());
        if !entry.is_fresh() {
            return false;
        }
        tracing::warn!(
            route,
            kind = ?fault.kind,
            stage = ?fault.stage,
            code = fault.code.as_deref().unwrap_or(""),
            status = fault.status.unwrap_or(0),
            "Hub catalog storage read failed"
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_keep_only_code_shaped_values() {
        assert_eq!(code(Some("AccessDenied")), Some("AccessDenied".into()));
        assert_eq!(code(Some("arn:aws:iam::123456789012:role/x")), None);
        assert_eq!(code(Some("")), None);
        assert_eq!(code(Some(&"A".repeat(65))), None);
    }

    #[test]
    fn sts_codes_map_to_actionable_kinds() {
        assert_eq!(sts_code_kind("AccessDenied"), FaultKind::Forbidden);
        assert_eq!(sts_code_kind("ExpiredToken"), FaultKind::Credentials);
        assert_eq!(
            sts_code_kind("SignatureDoesNotMatch"),
            FaultKind::Credentials
        );
        assert_eq!(
            sts_code_kind("MalformedPolicyDocument"),
            FaultKind::Configuration
        );
        assert_eq!(sts_code_kind("InternalFailure"), FaultKind::Unavailable);
    }

    fn sts(error: SdkError<AssumeRoleError, HttpResponse>) -> (FaultKind, Option<String>) {
        let fault = StorageFault::assume_role(&error);
        assert_eq!(fault.stage, FaultStage::AssumeRole);
        (fault.kind, fault.code)
    }

    #[test]
    fn assume_role_errors_name_their_category() {
        use aws_sdk_sts::error::{ConnectorError, ErrorMetadata};
        let refused = |code: &str, status: u16| {
            SdkError::service_error(
                AssumeRoleError::generic(ErrorMetadata::builder().code(code).build()),
                HttpResponse::new(
                    status.try_into().unwrap(),
                    aws_smithy_types::body::SdkBody::empty(),
                ),
            )
        };
        assert_eq!(
            sts(refused("AccessDenied", 403)),
            (FaultKind::Forbidden, Some("AccessDenied".into()))
        );
        assert_eq!(
            sts(refused("SignatureDoesNotMatch", 403)).0,
            FaultKind::Credentials
        );
        assert_eq!(sts(refused("ExpiredToken", 400)).0, FaultKind::Credentials);
        assert_eq!(
            sts(refused("MalformedPolicyDocument", 400)).0,
            FaultKind::Configuration
        );
        assert_eq!(sts(SdkError::timeout_error("slow")).0, FaultKind::Timeout);
        assert_eq!(
            sts(SdkError::dispatch_failure(ConnectorError::io(
                "refused".into()
            )))
            .0,
            FaultKind::Network
        );
        assert_eq!(
            sts(SdkError::dispatch_failure(ConnectorError::timeout(
                "slow".into()
            )))
            .0,
            FaultKind::Timeout
        );
        // The base identity could not be loaded (no task role, no environment).
        let missing = CredentialsError::not_loaded("no providers in chain provided credentials");
        assert_eq!(
            sts(SdkError::dispatch_failure(ConnectorError::other(
                missing.into(),
                None
            )))
            .0,
            FaultKind::Credentials
        );
    }

    #[test]
    fn the_log_mutes_a_repeated_category_per_route() {
        let log = FaultLog::default();
        let denied = StorageFault::new(FaultKind::Forbidden, FaultStage::Read);
        assert!(log.record("primary", &denied));
        assert!(!log.record("primary", &denied));
        assert!(log.record("secondary", &denied));
        assert!(log.record(
            "primary",
            &StorageFault::new(FaultKind::Timeout, FaultStage::Read)
        ));
    }
}
