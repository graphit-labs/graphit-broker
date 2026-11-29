//! Upstream browser logins: the stored flow between the redirect to the provider and its
//! callback.
//!
//! [`Control::begin_upstream_login`] stores the nonce, PKCE verifier and continuation under
//! digests of the `state` parameter and of a browser-binding cookie, and returns the
//! provider URL. [`Control::complete_upstream_login`] consumes that flow exactly once (only
//! the same browser can) and exchanges the authorization code.
use crate::{
    Control, Error, FlowContinuation, FlowPurpose, IssuedUpstreamAuthorization, OidcFlow,
    UpstreamBearerVerifier, UpstreamLogin, UpstreamLoginCallback, UpstreamLoginError,
    db::{Row, Sql},
    flow::{FLOW_TTL_MICROS, now},
    upstream_oidc::{
        browser::{copy_continuation, temporal_gate},
        invalid_state, login_failure, provider_error,
    },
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
fn entropy<const N: usize>() -> Result<Zeroizing<String>, Error> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::temporarily_unavailable())?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}
fn gate(original: Instant) -> Result<(), Error> {
    if Instant::now() >= original {
        Err(Error::deadline())
    } else {
        Ok(())
    }
}

/// A flow consumed from storage, handed to the provider exchange.
pub(crate) struct ConsumedUpstreamFlow {
    flow: OidcFlow,
    original: Instant,
    expires_mono: Instant,
}
impl ConsumedUpstreamFlow {
    pub(crate) fn flow(&self) -> &OidcFlow {
        &self.flow
    }
    pub(crate) fn original(&self) -> Instant {
        self.original
    }
    pub(crate) fn check(&self) -> Result<(), Error> {
        temporal_gate(self.original, self.flow.expires_at(), self.expires_mono)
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
    fn flow_digests(&self, state: &[u8], binding: &[u8]) -> Result<(String, String), Error> {
        let digest = |kind, value| {
            self.digester()
                .token(kind, value)
                .map(|digest| digest.to_sql_hex())
                .map_err(|_| Error::invalid_flow())
        };
        Ok((
            digest(TokenKind::OidcFlowState, state)?,
            digest(TokenKind::OidcBrowserBinding, binding)?,
        ))
    }
    async fn save_flow(&self, state: &[u8], binding: &[u8], flow: OidcFlow) -> Result<(), Error> {
        let json = flow.validate(self.flows())?;
        let (state, binding) = self.flow_digests(state, binding)?;
        let created = now()?;
        let expires = flow.expiry_micros();
        if expires <= created || expires - created > FLOW_TTL_MICROS {
            return Err(Error::invalid_flow());
        }
        let mut tx = self.db().write(self.deadline()).await?;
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
        .await?;
        tx.commit().await
    }
    /// Removes the flow and returns it; an expired flow is removed and refused.
    /// Reads and deletes one flow; the transaction ends by `original` so a request that runs
    /// out of time before COMMIT leaves the flow in place.
    async fn consume_flow(
        &self,
        state: &[u8],
        binding: &[u8],
        original: Instant,
    ) -> Result<OidcFlow, Error> {
        let (state, binding) = self.flow_digests(state, binding)?;
        let keys = [state.into(), binding.into()];
        let deadline = self.deadline().min(original);
        let mut tx = self.db().write(deadline).await?;
        let row: Row = tx
            .one(&FLOW, &keys)
            .await?
            .ok_or_else(Error::temporarily_unavailable)?;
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
        .map_err(|_| Error::internal("corrupt_flow", "stored sign-in flow is invalid"))?;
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
        if tx.exec(&DELETE_FLOW, &keys).await? != 1 {
            return Err(Error::storage());
        }
        let expired = expires <= now()?;
        tx.commit().await?;
        if expired {
            Err(Error::expired())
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
        if !matches!(&result, Err(e) if e.code == "outcome_uncertain") {
            gate(original).map_err(|e| UpstreamLoginError::new(e, None))?;
        }
        result.map_err(|failure| UpstreamLoginError::new(failure, None))
    }
    async fn begin_inner(
        &self,
        verifier: &UpstreamBearerVerifier,
        continuation: FlowContinuation,
        original: Instant,
    ) -> Result<IssuedUpstreamAuthorization, Error> {
        gate(original)?;
        let mono = Instant::now();
        let wall = SystemTime::now();
        let ttl = Duration::from_micros(FLOW_TTL_MICROS as u64);
        let expires_at = wall.checked_add(ttl).ok_or_else(Error::clock)?;
        let expires_mono = mono.checked_add(ttl).ok_or_else(Error::clock)?;
        continuation.to_json(self.flows())?;
        let random = entropy::<32>()?;
        let state = Zeroizing::new(format!("{}.{}", continuation.purpose().as_str(), *random));
        let nonce = entropy::<32>()?;
        let binding = entropy::<32>()?;
        let pkce = entropy::<48>()?;
        let location = verifier
            .browser_authorization(&continuation, &state, &nonce, &pkce, original)
            .await
            .map_err(login_failure)?;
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
        IssuedUpstreamAuthorization::committed(
            location,
            state,
            binding,
            expires_at,
            expires_mono,
            original,
        )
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
    ) -> Result<UpstreamLogin, UpstreamLoginError> {
        let refused = |failure| UpstreamLoginError::new(failure, None);
        gate(original).map_err(refused)?;
        let hint = upstream_login_purpose_hint(state);
        if hint.is_none() || !canonical_binding(binding) {
            return Err(refused(invalid_state()));
        }
        let mono = Instant::now();
        let wall = SystemTime::now();
        let flow = match self
            .consume_flow(state.as_bytes(), binding.as_bytes(), original)
            .await
        {
            Err(error) if error.code == "outcome_uncertain" => return Err(refused(error)),
            Err(error) if ["unavailable", "expired", "invalid_flow"].contains(&error.code) => {
                gate(original).map_err(refused)?;
                return Err(refused(invalid_state()));
            }
            Err(error) => return Err(refused(error)),
            Ok(flow) => flow,
        };
        gate(original).map_err(refused)?;
        // The hint chose a time budget; the stored flow decides the purpose.
        if hint != Some(flow.continuation().purpose()) {
            return Err(refused(invalid_state()));
        }
        let continuation = copy_continuation(flow.continuation());
        let consumed_error =
            |failure| UpstreamLoginError::new(failure, Some(copy_continuation(&continuation)));
        let expires_mono = flow
            .expires_at()
            .duration_since(wall)
            .map_err(|_| consumed_error(Error::expired()))
            .and_then(|delta| {
                mono.checked_add(delta)
                    .ok_or_else(|| consumed_error(Error::clock()))
            })?;
        let consumed = ConsumedUpstreamFlow {
            flow,
            original,
            expires_mono,
        };
        let result = match callback {
            UpstreamLoginCallback::ProviderError => Err(provider_error()),
            UpstreamLoginCallback::Code(code) => verifier
                .authenticate_browser(consumed, code)
                .await
                .map_err(login_failure),
        };
        gate(original).map_err(consumed_error)?;
        let login = result.map_err(consumed_error)?;
        if login.expired() {
            return Err(consumed_error(Error::expired()));
        }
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
        let budget = Duration::from_secs(30);
        let config = crate::DbConfig::sqlite(
            dir.path().join("private").join("broker.db"),
            budget,
            budget,
            budget,
            crate::FlowLimits::default(),
        )
        .unwrap();
        let db = Db::open(&config).await.unwrap();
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
            Err(Error::duplicate())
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
            Error::temporarily_unavailable()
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
            Error::temporarily_unavailable()
        );
        assert_eq!(
            control.save_flow(b"long", b"binding", flow(601)).await,
            Err(Error::invalid_flow())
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
            Error::expired()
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
            Error::temporarily_unavailable()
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
