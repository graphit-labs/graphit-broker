//! Browser authentication uses the configured resource owner's discovery and transport.
use super::*;
use crate::login_flow::ConsumedUpstreamFlow;
use crate::{FlowContinuation, FlowPurpose};
use oauth2::TokenResponse as _;
use oauth2::{
    AuthType, AuthUrl, ClientId, CsrfToken, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
};
use openidconnect::core::{
    CoreClient, CoreClientAuthMethod, CoreIdTokenVerifier, CoreJwsSigningAlgorithm, CoreTokenType,
    CoreUserInfoClaims,
};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientSecret, Nonce, SubjectIdentifier, TokenResponse,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamBrowserClaimsSource {
    IdToken,
    AccessToken,
    Userinfo,
}

/// Explicit browser configuration. This data never establishes an authenticated identity.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamBrowserClient {
    pub display_name: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "required_nonce")]
    pub require_nonce: bool,
    #[serde(default = "id_claims_source")]
    pub claims_source: UpstreamBrowserClaimsSource,
    #[serde(default)]
    pub id_token_additional_audiences: Vec<String>,
}
fn required_nonce() -> bool {
    true
}
fn id_claims_source() -> UpstreamBrowserClaimsSource {
    UpstreamBrowserClaimsSource::IdToken
}
impl Drop for UpstreamBrowserClient {
    fn drop(&mut self) {
        if let Some(secret) = self.client_secret.as_mut() {
            secret.zeroize();
        }
    }
}
impl fmt::Debug for UpstreamBrowserClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UpstreamBrowserClient([REDACTED])")
    }
}
impl UpstreamBrowserClient {
    pub(super) fn validate(&self) -> Result<(), Error> {
        let name = self.display_name.trim();
        let printable = regex::Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]+$")
            .map_err(|_| Error::configuration())?;
        if !(1..=80).contains(&name.chars().count())
            || !printable.is_match(name)
            || self.client_id.trim().is_empty()
            || self.client_id.contains('\0')
            || !trusted_url(&self.redirect_url, true)
            || self
                .scopes
                .iter()
                .any(|s| s.is_empty() || s.bytes().any(|b| b <= b' ' || b >= 127))
            || self
                .id_token_additional_audiences
                .iter()
                .any(|a| a.trim().is_empty() || a.contains('\0'))
        {
            return Err(Error::configuration());
        }
        Ok(())
    }
    pub fn id(&self, issuer: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(issuer.trim().trim_end_matches('/').as_bytes());
        hash.update([0]);
        hash.update(self.client_id.trim().as_bytes());
        format!("oidc_{}", URL_SAFE_NO_PAD.encode(&hash.finalize()[..12]))
    }
}

#[derive(Debug, Serialize)]
pub struct UpstreamBrowserOption {
    pub id: String,
    pub name: String,
}

/// A refused upstream login. The continuation is available only after this producer
/// consumed a matching SQL flow.
pub struct UpstreamLoginError {
    error: Error,
    continuation: Option<FlowContinuation>,
}
impl UpstreamLoginError {
    pub(crate) fn new(error: Error, continuation: Option<FlowContinuation>) -> Self {
        Self {
            error,
            continuation,
        }
    }
    pub fn error(&self) -> &Error {
        &self.error
    }
    pub fn into_error(self) -> Error {
        self.error
    }
    pub fn continuation(&self) -> Option<&FlowContinuation> {
        self.continuation.as_ref()
    }
}
impl fmt::Debug for UpstreamLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UpstreamLoginError")
            .field(&self.error)
            .finish()
    }
}
impl fmt::Display for UpstreamLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("upstream browser login failed")
    }
}
impl std::error::Error for UpstreamLoginError {}

pub enum UpstreamLoginCallback<'a> {
    Code(&'a str),
    ProviderError,
}

/// Created only after the flow INSERT's COMMIT is acknowledged.
pub struct IssuedUpstreamAuthorization {
    location: Url,
    state: Zeroizing<String>,
    binding: Zeroizing<String>,
    expires_at: SystemTime,
    expires_mono: Instant,
    original: Instant,
}
impl fmt::Debug for IssuedUpstreamAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedUpstreamAuthorization([REDACTED])")
    }
}
impl IssuedUpstreamAuthorization {
    pub fn location(&self) -> &Url {
        &self.location
    }
    pub fn state(&self) -> &str {
        &self.state
    }
    pub fn browser_binding(&self) -> &str {
        &self.binding
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    pub fn check(&self) -> Result<(), Error> {
        temporal_gate(self.original, self.expires_at, self.expires_mono)
    }
    pub(crate) fn committed(
        location: Url,
        state: Zeroizing<String>,
        binding: Zeroizing<String>,
        expires_at: SystemTime,
        expires_mono: Instant,
        original: Instant,
    ) -> Result<Self, Error> {
        let value = Self {
            location,
            state,
            binding,
            expires_at,
            expires_mono,
            original,
        };
        value.check()?;
        Ok(value)
    }
}

/// A completed upstream browser login: the stored flow it consumed and the provider's
/// verified profile. Only a real code exchange constructs one.
pub struct UpstreamLogin {
    continuation: FlowContinuation,
    issuer: String,
    profile: SessionProfile,
    username: String,
    organization: String,
    teams: Vec<String>,
    claim_roles: Option<Vec<String>>,
    role_selector: Option<String>,
    expires_at: SystemTime,
}
impl fmt::Debug for UpstreamLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UpstreamLogin([REDACTED])")
    }
}
impl UpstreamLogin {
    pub fn purpose(&self) -> FlowPurpose {
        self.continuation.purpose()
    }
    pub fn continuation(&self) -> &FlowContinuation {
        &self.continuation
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn profile(&self) -> &SessionProfile {
        &self.profile
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn organization(&self) -> &str {
        &self.organization
    }
    pub fn teams(&self) -> &[String] {
        &self.teams
    }
    pub fn claim_roles(&self) -> Option<&[String]> {
        self.claim_roles.as_deref()
    }
    pub fn role_selector(&self) -> Option<&str> {
        self.role_selector.as_deref()
    }
    /// The earliest of the provider tokens' and the flow's expiry has passed.
    pub fn expired(&self) -> bool {
        SystemTime::now() >= self.expires_at
    }
}
pub(crate) fn temporal_gate(
    original: Instant,
    wall: SystemTime,
    mono: Instant,
) -> Result<(), Error> {
    if Instant::now() >= original {
        return Err(Error::deadline());
    }
    if Instant::now() >= mono || SystemTime::now() >= wall {
        return Err(Error::expired());
    }
    Ok(())
}
pub(crate) fn copy_continuation(c: &FlowContinuation) -> FlowContinuation {
    match c {
        FlowContinuation::Admin { provider_id } => FlowContinuation::Admin {
            provider_id: provider_id.clone(),
        },
        FlowContinuation::OAuth {
            provider_id,
            request_id,
        } => FlowContinuation::OAuth {
            provider_id: provider_id.clone(),
            request_id: request_id.clone(),
        },
    }
}

impl UpstreamBearerVerifier {
    pub fn browser_options(&self, original: Instant) -> Result<Vec<UpstreamBrowserOption>, Error> {
        deadline(original).map_err(|_| Error::deadline())?;
        let result = self
            .browser_order
            .iter()
            .map(|(issuer, index)| {
                let client = &self.providers[issuer].config.browser_clients[*index];
                UpstreamBrowserOption {
                    id: client.id(issuer),
                    name: client.display_name.trim().to_owned(),
                }
            })
            .collect();
        deadline(original).map_err(|_| Error::deadline())?;
        Ok(result)
    }
    fn browser_provider(&self, id: &str) -> Result<(&Provider, &UpstreamBrowserClient), Error> {
        for (issuer, index) in &self.browser_order {
            let provider = &self.providers[issuer];
            let client = &provider.config.browser_clients[*index];
            if client.id(issuer) == id {
                return Ok((provider, client));
            }
        }
        Err(invalid_provider())
    }
    async fn browser_metadata(
        &self,
        p: &Provider,
        original: Instant,
    ) -> Result<CoreProviderMetadata, Error> {
        deadline(original)?;
        let end = original.min(
            Instant::now()
                .checked_add(p.config.request_timeout)
                .ok_or_else(Error::configuration)?,
        );
        let mut cache = tokio::time::timeout_at(end.into(), p.cache.lock())
            .await
            .map_err(|_| Error::deadline())?;
        let fresh = cache
            .updated
            .is_some_and(|at| Instant::now().duration_since(at) < p.config.cache_max_age);
        if !fresh || cache.metadata.is_none() {
            self.refresh(p, &mut cache, end, true).await?;
        }
        let metadata = cache
            .metadata
            .clone()
            .ok_or_else(Error::temporarily_unavailable)?;
        for endpoint in [
            Some(metadata.authorization_endpoint().as_str()),
            metadata.token_endpoint().map(|u| u.as_str()),
            metadata.userinfo_endpoint().map(|u| u.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            if !trusted_url(endpoint, p.config.allow_loopback_http) {
                return Err(Error::temporarily_unavailable());
            }
        }
        if metadata.token_endpoint().is_none() {
            return Err(Error::temporarily_unavailable());
        }
        deadline(original)?;
        Ok(metadata)
    }
    async fn browser_key_metadata(
        &self,
        p: &Provider,
        kid: Option<&str>,
        original: Instant,
    ) -> Result<CoreProviderMetadata, Error> {
        deadline(original)?;
        let end = original.min(
            Instant::now()
                .checked_add(p.config.request_timeout)
                .ok_or_else(Error::configuration)?,
        );
        let mut cache = tokio::time::timeout_at(end.into(), p.cache.lock())
            .await
            .map_err(|_| Error::deadline())?;
        if kid.is_some_and(|kid| !cache.has(kid)) {
            self.refresh(p, &mut cache, end, false).await?;
        }
        let metadata = cache
            .metadata
            .clone()
            .ok_or_else(Error::temporarily_unavailable)?;
        deadline(original)?;
        Ok(metadata)
    }
    pub(crate) async fn browser_authorization(
        &self,
        continuation: &FlowContinuation,
        state: &str,
        nonce: &str,
        verifier: &str,
        original: Instant,
    ) -> Result<Url, Error> {
        let (p, browser) = self.browser_provider(continuation.provider_id())?;
        let metadata = self.browser_metadata(p, original).await?;
        let client = oauth2::basic::BasicClient::new(ClientId::new(browser.client_id.clone()))
            .set_auth_uri(
                AuthUrl::new(metadata.authorization_endpoint().as_str().to_owned())
                    .map_err(|_| Error::temporarily_unavailable())?,
            )
            .set_redirect_uri(
                RedirectUrl::new(browser.redirect_url.clone())
                    .map_err(|_| Error::configuration())?,
            );
        let pkce = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(
            verifier.to_owned(),
        ));
        let mut request = client
            .authorize_url(|| CsrfToken::new(state.to_owned()))
            .set_pkce_challenge(pkce);
        let mut scopes = BTreeSet::new();
        for scope in std::iter::once("openid").chain(browser.scopes.iter().map(String::as_str)) {
            if scopes.insert(scope) {
                request = request.add_scope(Scope::new(scope.to_owned()));
            }
        }
        if browser.require_nonce {
            request = request.add_extra_param("nonce", nonce);
        }
        let (location, _) = request.url();
        deadline(original)?;
        Ok(location)
    }
    pub(crate) async fn authenticate_browser(
        &self,
        consumed: ConsumedUpstreamFlow,
        code: &str,
    ) -> Result<UpstreamLogin, Error> {
        let original = consumed.original();
        consumed.check()?;
        let flow = consumed.flow();
        let (p, browser) = self.browser_provider(flow.continuation().provider_id())?;
        if code.is_empty() || code.len() > p.config.limits.token_bytes.get() || code.contains('\0')
        {
            return Err(provider_error());
        }
        let metadata = self.browser_metadata(p, original).await?;
        let methods = metadata.token_endpoint_auth_methods_supported();
        let secret = browser.client_secret.as_ref().filter(|s| !s.is_empty());
        let auth = if secret.is_none() {
            AuthType::RequestBody
        } else if methods.is_none_or(|m| m.contains(&CoreClientAuthMethod::ClientSecretBasic)) {
            AuthType::BasicAuth
        } else if methods.is_some_and(|m| m.contains(&CoreClientAuthMethod::ClientSecretPost)) {
            AuthType::RequestBody
        } else {
            return Err(Error::temporarily_unavailable());
        };
        let endpoint = metadata
            .token_endpoint()
            .ok_or_else(Error::temporarily_unavailable)?
            .as_str()
            .to_owned();
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(browser.client_id.clone()),
            secret.map(|s| ClientSecret::new(s.clone())),
        )
        .set_redirect_uri(
            RedirectUrl::new(browser.redirect_url.clone()).map_err(|_| Error::configuration())?,
        )
        .set_auth_type(auth);
        let adapter = SdkAdapter {
            provider: p,
            operation: SdkOperation::Token(&endpoint),
        };
        let request = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|_| Error::temporarily_unavailable())?
            .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier().to_owned()));
        let end = original.min(
            Instant::now()
                .checked_add(p.config.request_timeout)
                .ok_or_else(Error::configuration)?,
        );
        let token = tokio::time::timeout_at(end.into(), request.request_async(&adapter))
            .await
            .map_err(|_| Error::deadline())?
            .map_err(|error| match error {
                openidconnect::RequestTokenError::ServerResponse(_) => provider_error(),
                _ => Error::temporarily_unavailable(),
            })?;
        consumed.check()?;
        if token.token_type() != &CoreTokenType::Bearer {
            return Err(invalid_identity());
        }
        let id = token.id_token().ok_or_else(invalid_identity)?;
        let raw_id = Zeroizing::new(id.to_string());
        if raw_id.len() > p.config.limits.token_bytes.get() {
            return Err(invalid_identity());
        }
        let (header, id_claims) = parts(&raw_id)?;
        valid_header(&header, p)?;
        let verification_metadata = self
            .browser_key_metadata(p, header.get("kid").and_then(Value::as_str), original)
            .await?;
        let algorithms = p
            .config
            .allowed_algorithms
            .iter()
            .map(|a| {
                serde_json::from_value::<CoreJwsSigningAlgorithm>(Value::String(format!("{a:?}")))
                    .map_err(|_| Error::configuration())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let algorithms = algorithms
            .into_iter()
            .filter(|a| {
                verification_metadata
                    .id_token_signing_alg_values_supported()
                    .contains(a)
            })
            .collect::<Vec<_>>();
        let verifier = CoreIdTokenVerifier::new_public_client(
            ClientId::new(browser.client_id.clone()),
            verification_metadata.issuer().clone(),
            verification_metadata.jwks().clone(),
        )
        .set_allowed_algs(algorithms)
        .set_other_audience_verifier_fn(|a| {
            browser
                .id_token_additional_audiences
                .iter()
                .any(|trusted| trusted == a.as_str())
        });
        let nonce = Nonce::new(flow.nonce().to_owned());
        let verified = if browser.require_nonce {
            id.claims(&verifier, &nonce)
        } else {
            id.claims(&verifier, |_nonce: Option<&Nonce>| Ok(()))
        }
        .map_err(|_| invalid_identity())?;
        let raw_sub = verified.subject().as_str();
        if raw_sub.is_empty()
            || raw_sub.contains('\0')
            || raw_sub.len() > p.config.limits.claim_string_bytes.get()
        {
            return Err(invalid_identity());
        }
        validate_azp(&id_claims, &browser.client_id)?;
        if let Some(expected) = verified.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                token.access_token(),
                id.signing_alg().map_err(|_| invalid_identity())?,
                id.signing_key(&verifier).map_err(|_| invalid_identity())?,
            )
            .map_err(|_| invalid_identity())?;
            if !bool::from(
                actual
                    .as_str()
                    .as_bytes()
                    .ct_eq(expected.as_str().as_bytes()),
            ) {
                return Err(invalid_identity());
            }
        }
        // The issuer creates these JWTs during the exchange. Observe their temporal
        // window after verification, retaining the already anchored flow deadline.
        let anchor_mono = Instant::now();
        let anchor = (SystemTime::now(), anchor_mono);
        let id_expiry = claim_expiry(&id_claims, anchor)?;
        let mut expiry = id_expiry.min(flow.expires_at());
        let access_claims;
        let selected = if browser.claims_source == UpstreamBrowserClaimsSource::AccessToken {
            let raw = token.access_token().secret();
            access_claims = self.verify_browser_access(p, raw, original).await?;
            if access_claims.get("sub").and_then(Value::as_str) != Some(raw_sub) {
                return Err(invalid_identity());
            }
            expiry = expiry.min(claim_expiry(&access_claims, anchor)?);
            &access_claims
        } else {
            &id_claims
        };
        let supplementary = if browser.claims_source == UpstreamBrowserClaimsSource::Userinfo
            && p.needs_userinfo(selected)?
        {
            let endpoint = client
                .user_info_url()
                .ok_or_else(Error::temporarily_unavailable)?
                .as_str()
                .to_owned();
            let captured = StdMutex::new(None);
            let adapter = SdkAdapter {
                provider: p,
                operation: SdkOperation::UserInfo(&endpoint, &captured),
            };
            let request = client
                .user_info(
                    token.access_token().clone(),
                    Some(SubjectIdentifier::new(raw_sub.to_owned())),
                )
                .map_err(|_| Error::temporarily_unavailable())?;
            let end = original.min(
                Instant::now()
                    .checked_add(p.config.request_timeout)
                    .ok_or_else(Error::configuration)?,
            );
            let _: CoreUserInfoClaims =
                tokio::time::timeout_at(end.into(), request.request_async(&adapter))
                    .await
                    .map_err(|_| Error::deadline())?
                    .map_err(|error| match error {
                        openidconnect::UserInfoError::ClaimsVerification(_) => invalid_identity(),
                        _ => Error::temporarily_unavailable(),
                    })?;
            let value = captured
                .into_inner()
                .map_err(|_| Error::temporarily_unavailable())?
                .ok_or_else(Error::temporarily_unavailable)?;
            if value.get("sub").and_then(Value::as_str) != Some(raw_sub) {
                return Err(invalid_identity());
            }
            Some(value)
        } else {
            None
        };
        let data = p
            .mapped_profile(selected, supplementary.as_ref())
            .map_err(|error| {
                if supplementary.is_some() {
                    Error::temporarily_unavailable()
                } else {
                    error
                }
            })?;
        let result = UpstreamLogin {
            continuation: copy_continuation(flow.continuation()),
            issuer: p.config.issuer.clone(),
            profile: data.profile,
            username: data.username,
            organization: data.organization,
            teams: data.teams,
            claim_roles: data.roles,
            role_selector: p.config.claims.roles.clone(),
            expires_at: expiry,
        };
        if result.expired() {
            return Err(Error::expired());
        }
        Ok(result)
    }
    async fn verify_browser_access(
        &self,
        p: &Provider,
        raw: &str,
        original: Instant,
    ) -> Result<Value, Error> {
        if raw.is_empty() || raw.len() > p.config.limits.token_bytes.get() {
            return Err(invalid_identity());
        }
        let (header, _) = parts(raw)?;
        let algorithm = valid_header(&header, p)?;
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(kid)) if !kid.is_empty() => Some(kid.as_str()),
            _ => return Err(invalid_identity()),
        };
        let end = original.min(
            Instant::now()
                .checked_add(p.config.request_timeout)
                .ok_or_else(Error::configuration)?,
        );
        let mut cache = tokio::time::timeout_at(end.into(), p.cache.lock())
            .await
            .map_err(|_| Error::deadline())?;
        if kid.is_some_and(|kid| !cache.has(kid)) {
            self.refresh(p, &mut cache, end, false).await?;
        }
        let keys = Arc::clone(&cache.keys);
        drop(cache);
        // This JWT is accepted only inside this producer's real token exchange, never as a resource credential.
        let validation = p
            .login_validation
            .get(&algorithm)
            .ok_or_else(invalid_identity)?;
        // A missing kid does not discard a valid signature: try the bounded, filtered
        // configured key set. This is private to the genuine code-exchange producer.
        let value = keys
            .iter()
            .filter(|key| key.accepts(kid, algorithm))
            .find_map(|key| {
                decode::<UniqueRoot<Value>>(raw, &key.key, validation)
                    .ok()
                    .map(|token| token.claims.0)
            })
            .ok_or_else(invalid_identity)?;
        deadline(original)?;
        Ok(value)
    }
}

fn valid_header(header: &Value, p: &Provider) -> Result<Algorithm, Error> {
    if ["crit", "b64", "jku", "x5u", "jwk", "x5c"]
        .iter()
        .any(|k| header.get(*k).is_some())
    {
        return Err(invalid_identity());
    }
    let algorithm: Algorithm =
        serde_json::from_value(header.get("alg").cloned().ok_or_else(invalid_identity)?)
            .map_err(|_| invalid_identity())?;
    if !p.config.allowed_algorithms.contains(&algorithm) {
        return Err(invalid_identity());
    }
    Ok(algorithm)
}
fn validate_azp(claims: &Value, client: &str) -> Result<(), Error> {
    let audience = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) if !a.is_empty() => a
            .iter()
            .map(|v| v.as_str().ok_or_else(invalid_identity))
            .collect::<Result<_, _>>()?,
        _ => return Err(invalid_identity()),
    };
    if !audience.contains(&client)
        || claims
            .get("azp")
            .is_some_and(|a| a.as_str() != Some(client))
        || (audience.len() > 1 && claims.get("azp").and_then(Value::as_str) != Some(client))
    {
        return Err(invalid_identity());
    }
    Ok(())
}
fn claim_expiry(claims: &Value, anchor: (SystemTime, Instant)) -> Result<SystemTime, Error> {
    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(invalid_identity)?;
    let now = anchor
        .0
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::clock())?
        .as_secs();
    for key in ["iat", "nbf"] {
        if let Some(value) = claims.get(key) {
            let n = value.as_u64().ok_or_else(invalid_identity)?;
            if n > now || (key == "iat" && n >= exp) {
                return Err(invalid_identity());
            }
        }
    }
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(exp))
        .ok_or_else(invalid_identity)?;
    if expiry <= anchor.0 {
        return Err(Error::expired());
    }
    Ok(expiry)
}

pub(super) struct MappedProfile {
    pub(super) profile: SessionProfile,
    pub(super) username: String,
    pub(super) organization: String,
    pub(super) teams: Vec<String>,
    pub(super) roles: Option<Vec<String>>,
}
impl Provider {
    fn needs_userinfo(&self, base: &Value) -> Result<bool, Error> {
        // Validate every present selected value before treating absent profile data as supplementary.
        let c = &self.claims;
        let cap = self.config.limits.claim_string_bytes.get();
        let mut missing = c.username.select(base).is_empty();
        if !missing {
            c.username.single(base, true, cap)?;
        }
        for selector in [&c.name, &c.email, &c.organization].into_iter().flatten() {
            if selector.select(base).is_empty() {
                missing = true;
            } else {
                selector.single(base, false, cap)?;
            }
        }
        if let Some(selector) = &c.teams {
            if selector.select(base).is_empty() {
                missing = true;
            } else {
                selector.multi(base, cap, self.config.limits.teams.get())?;
            }
        }
        c.subject.single(base, true, cap)?;
        if let Some(selector) = &c.roles {
            let roles = selector.multi(base, 128, self.config.limits.token_bytes.get())?;
            if roles.iter().any(|role| !safe_identity_segment(role, 128)) {
                return Err(invalid_identity());
            }
        }
        Ok(missing)
    }
    pub(super) fn mapped_profile(
        &self,
        base: &Value,
        supplementary: Option<&Value>,
    ) -> Result<MappedProfile, Error> {
        let l = self.config.limits;
        let cap = l.claim_string_bytes.get();
        let c = &self.claims;
        let subject = c.subject.single(base, true, cap)?;
        if subject.len() > 512
            || self.config.issuer.chars().count() + subject.chars().count() + 1 > 1024
        {
            return Err(invalid());
        }
        let selected = |s: &Selector| {
            if s.select(base).is_empty() {
                supplementary.unwrap_or(base)
            } else {
                base
            }
        };
        let optional = |s: &Option<Selector>| {
            s.as_ref()
                .map(|s| s.single(selected(s), false, cap))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let username = c.username.single(selected(&c.username), true, cap)?;
        let teams = c
            .teams
            .as_ref()
            .map(|s| s.multi(selected(s), cap, l.teams.get()))
            .transpose()?
            .unwrap_or_default();
        let roles = c
            .roles
            .as_ref()
            .map(|s| s.multi(base, 128, l.token_bytes.get()))
            .transpose()?;
        if roles
            .as_ref()
            .is_some_and(|r| r.iter().any(|r| !safe_identity_segment(r, 128)))
        {
            return Err(invalid());
        }
        let profile = SessionProfile {
            subject,
            name: optional(&c.name)?,
            email: optional(&c.email)?,
        };
        let organization = optional(&c.organization)?;
        let bytes = serde_json::to_vec(&ProfileProjection {
            subject: &profile.subject,
            issuer: &self.config.issuer,
            username: &username,
            name: &profile.name,
            email: &profile.email,
            organization: &organization,
            teams: &teams,
        })
        .map_err(|_| invalid())?;
        if bytes.len() > l.profile_json_bytes.get() {
            return Err(invalid());
        }
        Ok(MappedProfile {
            profile,
            username,
            organization,
            teams,
            roles,
        })
    }
}
