//! Upstream browser logins: the stored flow between the redirect to the provider and its
//! callback.
//!
//! [`Control::begin_upstream_login`] stores the nonce, PKCE verifier and continuation under
//! digests of the `state` parameter and of a browser-binding cookie, and returns the
//! provider URL. [`Control::complete_upstream_login`] consumes that flow exactly once (only
//! the same browser can) and exchanges the authorization code.
use crate::{
    Control, ControlError, FlowContinuation, FlowPurpose, IssuedUpstreamAuthorization, OidcFlow,
    UpstreamBearerVerifier, UpstreamLoginCallback, UpstreamLoginError, UpstreamLoginFailure,
    VerifiedUpstreamLogin,
    db::{Row, Sql},
    error::Error,
    flow::{FLOW_TTL_MICROS, now},
    upstream_oidc::browser::{copy_continuation, temporal_gate},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_security::TokenKind;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// Full state size: a purpose hint plus 32 unpredictable bytes encoded without padding.
pub const UPSTREAM_LOGIN_STATE_BYTES: usize = 49;

/// The purpose a `state` value claims. Only consuming its stored flow proves it.
pub fn upstream_login_purpose_hint(state: &str) -> Option<FlowPurpose> {
    if state.len() != UPSTREAM_LOGIN_STATE_BYTES {
        return None;
    }
    let (prefix, random) = state.split_once('.')?;
    if !canonical_binding(random) {
        return None;
    }
    match prefix {
        "admin" => Some(FlowPurpose::Admin),
        "oauth" => Some(FlowPurpose::OAuth),
        _ => None,
    }
}
fn canonical_binding(raw: &str) -> bool {
    raw.len() == 43
        && URL_SAFE_NO_PAD
            .decode(raw)
            .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == raw)
}
fn entropy<const N: usize>() -> Result<Zeroizing<String>, ControlError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| ControlError::Unavailable)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}
fn gate(original: Instant) -> Result<(), ControlError> {
    if Instant::now() >= original {
        Err(ControlError::Deadline)
    } else {
        Ok(())
    }
}
fn failure(error: Error) -> ControlError {
    ControlError::from(error)
}

/// A flow consumed from storage, handed to the provider exchange.
pub(crate) struct ConsumedUpstreamFlow {
    flow: OidcFlow,
    original: Instant,
    binding: Zeroizing<String>,
    expires_mono: Instant,
}
impl ConsumedUpstreamFlow {
    pub(crate) fn flow(&self) -> &OidcFlow {
        &self.flow
    }
    pub(crate) fn original(&self) -> Instant {
        self.original
    }
    pub(crate) fn expires_mono(&self) -> Instant {
        self.expires_mono
    }
    pub(crate) fn check(&self) -> Result<(), ControlError> {
        temporal_gate(self.original, self.flow.expires_at(), self.expires_mono)
    }
    pub(crate) fn into_binding(self) -> Zeroizing<String> {
        self.binding
    }
}

static INSERT_FLOW: Sql = Sql::new(
    "INSERT INTO oidc_flows(state_hash,browser_binding_hash,nonce,pkce_verifier,purpose,\
     continuation_json,expires_at,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
);
static FLOW: Sql = Sql::new(
    "SELECT nonce,pkce_verifier,purpose,continuation_json,expires_at,created_at FROM oidc_flows \
     WHERE state_hash=$1 AND browser_binding_hash=$2 FOR UPDATE",
);
static DELETE_FLOW: Sql =
    Sql::new("DELETE FROM oidc_flows WHERE state_hash=$1 AND browser_binding_hash=$2");

impl Control {
    fn flow_digests(&self, state: &[u8], binding: &[u8]) -> Result<(String, String), ControlError> {
        let digest = |kind, value| {
            self.digester()
                .token(kind, value)
                .map(|digest| digest.to_sql_hex())
                .map_err(|_| ControlError::InvalidFlow)
        };
        Ok((
            digest(TokenKind::OidcFlowState, state)?,
            digest(TokenKind::OidcBrowserBinding, binding)?,
        ))
    }
    async fn save_flow(
        &self,
        state: &[u8],
        binding: &[u8],
        flow: OidcFlow,
    ) -> Result<(), ControlError> {
        let json = flow.validate(self.flows())?;
        let (state, binding) = self.flow_digests(state, binding)?;
        let created = now().map_err(failure)?;
        let expires = flow.expiry_micros();
        if expires <= created || expires - created > FLOW_TTL_MICROS {
            return Err(ControlError::InvalidFlow);
        }
        let mut tx = self.db().write(self.deadline()).await.map_err(failure)?;
        tx.exec(
            &INSERT_FLOW,
            &[
                state.into(),
                binding.into(),
                flow.nonce().into(),
                flow.pkce_verifier().into(),
                flow.continuation().purpose().as_str().into(),
                json.into(),
                expires.into(),
                created.into(),
            ],
        )
        .await
        .map_err(|error| match error.code {
            "duplicate" => ControlError::FlowExists,
            _ => failure(error),
        })?;
        tx.commit().await.map_err(failure)
    }
    /// Removes the flow and returns it; an expired flow is removed and refused.
    /// Reads and deletes one flow; the transaction ends by `original` so a request that runs
    /// out of time before COMMIT leaves the flow in place.
    async fn consume_flow(
        &self,
        state: &[u8],
        binding: &[u8],
        original: Instant,
    ) -> Result<OidcFlow, ControlError> {
        let (state, binding) = self.flow_digests(state, binding)?;
        let keys = [state.into(), binding.into()];
        let deadline = self.deadline().min(original);
        let mut tx = self.db().write(deadline).await.map_err(failure)?;
        let row: Row = tx
            .one(&FLOW, &keys)
            .await
            .map_err(failure)?
            .ok_or(ControlError::Unavailable)?;
        let stored = (|| {
            Ok::<_, Error>((
                row.text(0)?.to_owned(),
                row.text(1)?.to_owned(),
                row.text(2)?.to_owned(),
                row.text(3)?.to_owned(),
                row.int(4)?,
                row.int(5)?,
            ))
        })()
        .map_err(|_| ControlError::CorruptFlow)?;
        let (nonce, verifier, purpose, continuation, expires, created) = stored;
        let flow = OidcFlow::stored(
            nonce,
            verifier,
            &purpose,
            &continuation,
            expires,
            created,
            self.flows(),
        )?;
        if tx.exec(&DELETE_FLOW, &keys).await.map_err(failure)? != 1 {
            return Err(ControlError::Storage);
        }
        let expired = expires <= now().map_err(failure)?;
        tx.commit().await.map_err(failure)?;
        if expired {
            Err(ControlError::Expired)
        } else {
            Ok(flow)
        }
    }

    /// Starts an upstream browser login for `continuation` and returns where to send the
    /// browser, with the state and the binding cookie value. `verifier` is the configured upstream
    /// trust whose provider the continuation names.
    pub async fn begin_upstream_login(
        &self,
        verifier: &UpstreamBearerVerifier,
        continuation: FlowContinuation,
        original: Instant,
    ) -> Result<IssuedUpstreamAuthorization, UpstreamLoginError> {
        let result = self.begin_inner(verifier, continuation, original).await;
        // An unknown commit outcome keeps priority over a crossed deadline.
        if !matches!(
            result,
            Err(UpstreamLoginFailure::Control(
                ControlError::OutcomeUncertain
            ))
        ) {
            gate(original).map_err(|e| UpstreamLoginError::new(e.into(), None))?;
        }
        result.map_err(|failure| UpstreamLoginError::new(failure, None))
    }
    async fn begin_inner(
        &self,
        verifier: &UpstreamBearerVerifier,
        continuation: FlowContinuation,
        original: Instant,
    ) -> Result<IssuedUpstreamAuthorization, UpstreamLoginFailure> {
        gate(original)?;
        let mono = Instant::now();
        let wall = SystemTime::now();
        let ttl = Duration::from_micros(FLOW_TTL_MICROS as u64);
        let expires_at = wall.checked_add(ttl).ok_or(ControlError::Clock)?;
        let expires_mono = mono.checked_add(ttl).ok_or(ControlError::Clock)?;
        continuation.to_json(self.flows())?;
        let random = entropy::<32>()?;
        let state = Zeroizing::new(format!("{}.{}", continuation.purpose().as_str(), *random));
        let nonce = entropy::<32>()?;
        let binding = entropy::<32>()?;
        let pkce = entropy::<48>()?;
        let location = verifier
            .browser_authorization(&continuation, &state, &nonce, &pkce, original)
            .await?;
        temporal_gate(original, expires_at, expires_mono)?;
        let flow = OidcFlow::new(
            nonce.to_string(),
            pkce.to_string(),
            continuation,
            expires_at,
            self.flows(),
        )?;
        self.save_flow(state.as_bytes(), binding.as_bytes(), flow)
            .await?;
        temporal_gate(original, expires_at, expires_mono)?;
        Ok(IssuedUpstreamAuthorization::committed(
            location,
            state,
            binding,
            expires_at,
            expires_mono,
            original,
        )?)
    }

    /// Consumes the flow `state` names for this browser binding and exchanges the code.
    /// A failure after consumption carries the flow's continuation.
    pub async fn complete_upstream_login(
        &self,
        verifier: &UpstreamBearerVerifier,
        state: &str,
        binding: &str,
        callback: UpstreamLoginCallback<'_>,
        original: Instant,
    ) -> Result<VerifiedUpstreamLogin, UpstreamLoginError> {
        let refused = |failure| UpstreamLoginError::new(failure, None);
        gate(original).map_err(|e| refused(e.into()))?;
        let hint = upstream_login_purpose_hint(state);
        if hint.is_none() || !canonical_binding(binding) {
            return Err(refused(UpstreamLoginFailure::InvalidState));
        }
        let mono = Instant::now();
        let wall = SystemTime::now();
        let flow = match self
            .consume_flow(state.as_bytes(), binding.as_bytes(), original)
            .await
        {
            Err(ControlError::OutcomeUncertain) => {
                return Err(refused(ControlError::OutcomeUncertain.into()));
            }
            Err(ControlError::Unavailable | ControlError::Expired | ControlError::InvalidFlow) => {
                gate(original).map_err(|e| refused(e.into()))?;
                return Err(refused(UpstreamLoginFailure::InvalidState));
            }
            Err(error) => return Err(refused(error.into())),
            Ok(flow) => flow,
        };
        gate(original).map_err(|e| refused(e.into()))?;
        // The hint chose a time budget; the stored flow decides the purpose.
        if hint != Some(flow.continuation().purpose()) {
            return Err(refused(UpstreamLoginFailure::InvalidState));
        }
        let continuation = copy_continuation(flow.continuation());
        let consumed_error =
            |failure| UpstreamLoginError::new(failure, Some(copy_continuation(&continuation)));
        let expires_mono = flow
            .expires_at()
            .duration_since(wall)
            .map_err(|_| consumed_error(ControlError::Expired.into()))
            .and_then(|delta| {
                mono.checked_add(delta)
                    .ok_or_else(|| consumed_error(ControlError::Clock.into()))
            })?;
        let consumed = ConsumedUpstreamFlow {
            flow,
            original,
            binding: Zeroizing::new(binding.to_owned()),
            expires_mono,
        };
        let result = match callback {
            UpstreamLoginCallback::ProviderError => Err(UpstreamLoginFailure::ProviderError),
            UpstreamLoginCallback::Code(code) => {
                verifier.authenticate_browser(consumed, code).await
            }
        };
        gate(original).map_err(|e| consumed_error(e.into()))?;
        let login = result.map_err(consumed_error)?;
        login
            .check(verifier)
            .map_err(|e| consumed_error(e.into()))?;
        Ok(login)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use broker_security::{CredentialDigester, DigestLimits};
    use std::{num::NonZeroUsize, sync::Arc};

    fn flow(seconds: u64) -> OidcFlow {
        OidcFlow::new(
            "nonce".into(),
            "a".repeat(43),
            FlowContinuation::OAuth {
                provider_id: "provider".into(),
                request_id: "request".into(),
            },
            SystemTime::now() + Duration::from_secs(seconds),
            crate::FlowLimits::default(),
        )
        .unwrap()
    }
    #[tokio::test]
    async fn flows_are_consumed_once_by_their_browser_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let db = Db::sqlite(&dir.path().join("private").join("broker.db"), deadline)
            .await
            .unwrap();
        let n = |v| NonZeroUsize::new(v).unwrap();
        let digester = CredentialDigester::new(
            Zeroizing::new(vec![7; 32].into_boxed_slice()),
            DigestLimits::new(n(256), n(8192), n(256), n(512), n(256)).unwrap(),
        )
        .unwrap();
        let control = Control::new(db, Arc::new(digester), None, Duration::from_secs(30));
        control
            .save_flow(b"state", b"binding", flow(60))
            .await
            .unwrap();
        assert_eq!(
            control.save_flow(b"state", b"binding", flow(60)).await,
            Err(ControlError::FlowExists)
        );
        assert_eq!(
            control
                .consume_flow(
                    b"state",
                    b"other",
                    Instant::now() + std::time::Duration::from_secs(60)
                )
                .await
                .unwrap_err(),
            ControlError::Unavailable
        );
        let flow_back = control
            .consume_flow(
                b"state",
                b"binding",
                Instant::now() + std::time::Duration::from_secs(60),
            )
            .await
            .unwrap();
        assert_eq!(flow_back.nonce(), "nonce");
        assert_eq!(flow_back.continuation().request_id(), Some("request"));
        assert_eq!(
            control
                .consume_flow(
                    b"state",
                    b"binding",
                    Instant::now() + std::time::Duration::from_secs(60)
                )
                .await
                .unwrap_err(),
            ControlError::Unavailable
        );
        assert_eq!(
            control.save_flow(b"long", b"binding", flow(601)).await,
            Err(ControlError::InvalidFlow)
        );
        control
            .save_flow(b"stale", b"binding", flow(60))
            .await
            .unwrap();
        let mut tx = control.db().write(deadline).await.unwrap();
        static EXPIRE: Sql = Sql::new("UPDATE oidc_flows SET expires_at=created_at+1");
        tx.exec(&EXPIRE, &[]).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            control
                .consume_flow(
                    b"stale",
                    b"binding",
                    Instant::now() + std::time::Duration::from_secs(60)
                )
                .await
                .unwrap_err(),
            ControlError::Expired
        );
        assert_eq!(
            control
                .consume_flow(
                    b"stale",
                    b"binding",
                    Instant::now() + std::time::Duration::from_secs(60)
                )
                .await
                .unwrap_err(),
            ControlError::Unavailable
        );
    }
    #[test]
    fn purpose_hint_accepts_only_exact_prefix_and_canonical_entropy() {
        let random = URL_SAFE_NO_PAD.encode([0u8; 32]);
        for (prefix, purpose) in [("admin", FlowPurpose::Admin), ("oauth", FlowPurpose::OAuth)] {
            assert_eq!(
                upstream_login_purpose_hint(&format!("{prefix}.{random}")),
                Some(purpose)
            );
        }
        for invalid in [
            random.clone(),
            format!("other.{random}"),
            format!("Admin.{random}"),
            format!("admin.{random}="),
            format!("admin.{}", "A".repeat(42)),
            format!("admin.{}B", "A".repeat(42)),
        ] {
            assert_eq!(upstream_login_purpose_hint(&invalid), None);
        }
        assert!(canonical_binding(&random));
        assert!(!canonical_binding(&format!("admin.{random}")));
    }
}
