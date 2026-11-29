//! Embedding and rerank providers for the Broker model routes.
//!
//! Remote providers are plain JSON over `reqwest`; local GGUF models run in-process on
//! `llama-cpp-2`. Every call takes the caller's deadline; dropping a call cancels it.
mod embed;
mod http;
mod local;
mod manifest;
mod rerank;

pub use embed::{EmbeddingBackend, GoogleFamily, Outcome, RemoteEmbeddings};
pub use http::{HttpClient, HttpOptions};
pub use local::{
    DOCUMENT_PREFIX, Device, LocalModel, LocalOptions, Precision, QUERY_PREFIX, ScoreTransform,
    Task,
};
pub use manifest::{Manifest, ManifestLimits};
pub use rerank::{GraphitService, RemoteRerank, RerankBackend, RerankResult};

use std::{fmt, future::Future, time::Instant};

/// Whether a text is a search query or a document to be found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputType {
    Query,
    Document,
}

/// A provider failure. Messages never contain caller text or provider bodies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// The operation was abandoned by its caller.
    Cancelled,
    /// The caller's deadline passed.
    Deadline,
    /// The backend was stopped.
    Closed,
    /// The local model queue is full.
    Busy,
    /// The configuration or request is not acceptable.
    Invalid,
    /// A configured size limit was exceeded.
    Limit,
    /// The provider answered with a non-success HTTP status.
    Status(u16),
    /// The provider could not be reached.
    Network,
    /// The provider or model output has the wrong shape or non-finite values.
    Shape,
    /// The local model failed to load or run.
    Model(&'static str),
}
impl Error {
    /// A cancellation or deadline, whose real cause is the caller's own state.
    pub fn temporal(&self) -> bool {
        matches!(self, Self::Cancelled | Self::Deadline)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "provider status {status}"),
            Self::Model(reason) => write!(f, "local model: {reason}"),
            other => write!(f, "{other:?}"),
        }
    }
}
impl std::error::Error for Error {}

/// Runs `work` until `deadline`.
pub(crate) async fn bounded<T>(
    deadline: Instant,
    work: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    tokio::time::timeout_at(deadline.into(), work)
        .await
        .unwrap_or(Err(Error::Deadline))
}

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}
