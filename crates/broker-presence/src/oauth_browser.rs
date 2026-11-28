//! Public browser composition of sealed authorization and LOCAL/upstream producers.
mod forms;
pub(crate) mod views;

use super::{oauth_response::OAuthResponseRenderer, upstream_login_flow_cookie};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::{MethodFilter, on},
};
use broker_control::{
    AuthorizedOidcAuthorization, BrowserOidcAuthorization, Control, ControlError, FlowContinuation,
    LocalAuthStep, LocalCaptchaChallenge, LocalCaptchaProvider, LocalLogin, LoginError,
    OidcAuthorizationError, OidcAuthorizationInput, OidcAuthorizationPolicy,
    OidcAuthorizationRequestInfo, PendingLocalAuth, PostgresControlStore, PreparedOidcLogin,
    SqliteControlStore, UpstreamBearerVerifier, UpstreamBrowserOption, UpstreamLoginError,
};
use broker_security::{LOCAL_PASSWORD_MAX_BYTES, LocalAuthBinding, LocalAuthPurpose};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct OidcBrowserHttpConfig {
    pub authorization: Arc<OidcAuthorizationPolicy>,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub cookie_secure: bool,
}
enum Backend {
    Postgres {
        store: Arc<PostgresControlStore>,
        upstream: Option<Arc<UpstreamBearerVerifier>>,
    },
    Sqlite {
        store: Arc<SqliteControlStore>,
        upstream: Option<Arc<UpstreamBearerVerifier>>,
    },
}
struct BrowserState {
    control: Arc<Control>,
    local: Option<Arc<LocalLogin>>,
    backend: Backend,
    config: OidcBrowserHttpConfig,
    renderer: OAuthResponseRenderer,
    views: views::Views,
}
impl BrowserState {
    fn router(
        control: Arc<Control>,
        local: Option<Arc<LocalLogin>>,
        backend: Backend,
        config: OidcBrowserHttpConfig,
    ) -> Result<Router, ControlError> {
        if !crate::http::valid_timeout(config.request_timeout)
            || isize::try_from(config.body_bytes.get()).is_err()
        {
            return Err(ControlError::Configuration);
        }
        Ok(Router::new()
            .route(
                "/oauth/authorize",
                on(MethodFilter::GET.or(MethodFilter::POST), authorize),
            )
            .route(
                "/oauth/login",
                on(MethodFilter::GET.or(MethodFilter::POST), login),
            )
            .with_state(Arc::new(Self {
                control,
                local,
                backend,
                config,
                renderer: OAuthResponseRenderer::new().map_err(|_| ControlError::Configuration)?,
                views: views::Views::new()?,
            })))
    }
    async fn admit_browser<'a>(
        &self,
        input: OidcAuthorizationInput<'a>,
        end: Instant,
    ) -> Result<BrowserOidcAuthorization<'a>, Error> {
        Ok(match &self.backend {
            Backend::Postgres { store, .. } => {
                store
                    .browser_oidc_authorizations(&self.config.authorization)
                    .admit_browser(input, end)
                    .await?
            }
            Backend::Sqlite { store, .. } => {
                store
                    .browser_oidc_authorizations(self.config.authorization.clone())
                    .admit_browser(input, end)
                    .await?
            }
        })
    }
    async fn load(
        &self,
        raw: &str,
        end: Instant,
    ) -> Result<Option<OidcAuthorizationRequestInfo>, Error> {
        Ok(match &self.backend {
            Backend::Postgres { store, .. } => {
                store
                    .browser_oidc_authorizations(&self.config.authorization)
                    .load(raw, end)
                    .await?
            }
            Backend::Sqlite { store, .. } => {
                store
                    .browser_oidc_authorizations(self.config.authorization.clone())
                    .load(raw, end)
                    .await?
            }
        })
    }
    async fn complete(
        &self,
        raw: &str,
        prepared: PreparedOidcLogin,
        end: Instant,
    ) -> Result<AuthorizedOidcAuthorization, Error> {
        Ok(match &self.backend {
            Backend::Postgres { store, .. } => {
                store
                    .browser_oidc_authorizations(&self.config.authorization)
                    .complete(raw, prepared, end)
                    .await?
            }
            Backend::Sqlite { store, .. } => {
                store
                    .browser_oidc_authorizations(self.config.authorization.clone())
                    .complete(raw, prepared, end)
                    .await?
            }
        })
    }
    fn options(&self, end: Instant) -> Result<Vec<UpstreamBrowserOption>, Error> {
        Ok(match &self.backend {
            Backend::Postgres {
                upstream: Some(verifier),
                ..
            }
            | Backend::Sqlite {
                upstream: Some(verifier),
                ..
            } => verifier.browser_options(end)?,
            _ => Vec::new(),
        })
    }
    fn local(&self) -> Option<LocalOwner<'_>> {
        Some(LocalOwner {
            control: &self.control,
            local: self.local.as_deref()?,
        })
    }
}
pub fn oidc_browser_router(
    control: Arc<Control>,
    store: Arc<PostgresControlStore>,
    config: OidcBrowserHttpConfig,
    local: Option<Arc<LocalLogin>>,
    upstream: Option<Arc<UpstreamBearerVerifier>>,
) -> Result<Router, ControlError> {
    BrowserState::router(
        control,
        local,
        Backend::Postgres { store, upstream },
        config,
    )
}
/// The OAuth browser routes over SQLite with local sign-in only. Without `local`, local
/// sign-in is disabled.
pub fn sqlite_local_oidc_browser_router(
    control: Arc<Control>,
    store: Arc<SqliteControlStore>,
    config: OidcBrowserHttpConfig,
    local: Option<Arc<LocalLogin>>,
) -> Result<Router, ControlError> {
    let backend = Backend::Sqlite {
        store,
        upstream: None,
    };
    BrowserState::router(control, local, backend, config)
}
/// The OAuth browser routes over SQLite with local and upstream sign-in.
pub fn sqlite_oidc_browser_router(
    control: Arc<Control>,
    store: Arc<SqliteControlStore>,
    config: OidcBrowserHttpConfig,
    local: Option<Arc<LocalLogin>>,
    upstream: Arc<UpstreamBearerVerifier>,
) -> Result<Router, ControlError> {
    let backend = Backend::Sqlite {
        store,
        upstream: Some(upstream),
    };
    BrowserState::router(control, local, backend, config)
}
/// Local sign-in for OAuth authorization.
struct LocalOwner<'a> {
    control: &'a Control,
    local: &'a LocalLogin,
}
impl LocalOwner<'_> {
    fn challenge(&self) -> Option<LocalCaptchaChallenge> {
        self.local.challenge(LocalAuthPurpose::OauthAuthorize)
    }
    fn presentation(&self, error: Option<&Error>) -> Result<views::PasswordPresentation, Error> {
        let challenge = match error {
            Some(Error::Login(LoginError::CaptchaRequired(c))) => Some(c.clone()),
            _ => self
                .local
                .next_password_challenge(LocalAuthPurpose::OauthAuthorize)
                .map_err(LoginError::Failed)?,
        };
        Ok(views::PasswordPresentation { challenge })
    }
    async fn begin(
        &self,
        username: &str,
        password: &str,
        captcha: Option<&str>,
        binding: LocalAuthBinding<'_>,
        end: Instant,
    ) -> Result<LocalAuthStep, Error> {
        within(
            end,
            self.local
                .password(self.control, username, password, captcha, binding),
        )
        .await
    }
    async fn password_change(
        &self,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        password: &str,
        end: Instant,
    ) -> Result<LocalAuthStep, Error> {
        within(
            end,
            self.local
                .change_password(self.control, raw, binding, password),
        )
        .await
    }
    async fn mfa(
        &self,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        code: &str,
        end: Instant,
    ) -> Result<LocalAuthStep, Error> {
        within(end, self.local.mfa(self.control, raw, binding, code)).await
    }
    async fn load(
        &self,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        end: Instant,
    ) -> Result<PendingLocalAuth, Error> {
        within(end, self.local.load(self.control, raw, binding)).await
    }
}
/// Runs a local sign-in step until `end`.
async fn within<T>(
    end: Instant,
    work: impl Future<Output = Result<T, LoginError>>,
) -> Result<T, Error> {
    tokio::time::timeout_at(end.into(), work)
        .await
        .unwrap_or_else(|_| Err(LoginError::Failed(broker_control::Error::deadline())))
        .map_err(Error::Login)
}

#[derive(Debug)]
enum Error {
    Input(StatusCode),
    Control(ControlError),
    Authorization(OidcAuthorizationError),
    Login(LoginError),
    Upstream(UpstreamLoginError),
}
impl From<ControlError> for Error {
    fn from(e: ControlError) -> Self {
        Self::Control(e)
    }
}
impl From<OidcAuthorizationError> for Error {
    fn from(e: OidcAuthorizationError) -> Self {
        Self::Authorization(e)
    }
}
impl From<LoginError> for Error {
    fn from(e: LoginError) -> Self {
        Self::Login(e)
    }
}
impl From<UpstreamLoginError> for Error {
    fn from(e: UpstreamLoginError) -> Self {
        Self::Upstream(e)
    }
}
fn gate(original: Instant) -> Result<(), Error> {
    if Instant::now() >= original {
        Err(ControlError::Deadline.into())
    } else {
        Ok(())
    }
}
fn redirect(location: &str, original: Instant) -> Result<Response, Error> {
    gate(original)?;
    let location =
        HeaderValue::from_str(location).map_err(|_| Error::Input(StatusCode::BAD_REQUEST))?;
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SEE_OTHER;
    response.headers_mut().insert(header::LOCATION, location);
    super::oauth_response::privacy_headers(&mut response);
    gate(original)?;
    Ok(response)
}
fn login_url(request: &str) -> String {
    format!(
        "/oauth/login?{}",
        form_urlencoded::Serializer::new(String::new())
            .append_pair("id", request)
            .finish()
    )
}
async fn authorize(State(state): State<Arc<BrowserState>>, request: Request) -> Response {
    if request.method() == Method::HEAD {
        return head_rejected();
    }
    let Some(end) = Instant::now().checked_add(state.config.request_timeout) else {
        return views::unavailable();
    };
    let result = async {
        let fields = forms::read(request, true, state.config.body_bytes.get(), end).await?;
        let resources: Vec<_> = fields.resources.iter().map(|s| s.as_str()).collect();
        let prompts: Vec<_> = fields.get("prompt").split_whitespace().collect();
        let input = OidcAuthorizationInput {
            client_id: fields.get("client_id"),
            redirect_uri: fields.get("redirect_uri"),
            response_type: fields.get("response_type"),
            scope: fields.get("scope"),
            state: fields.get("state"),
            nonce: fields.get("nonce"),
            code_challenge: fields.get("code_challenge"),
            code_challenge_method: fields.get("code_challenge_method"),
            response_mode: fields.optional("response_mode"),
            resources: &resources,
            prompts: &prompts,
        };
        match state.admit_browser(input, end).await? {
            BrowserOidcAuthorization::Pending(pending) => {
                let target = pending.info().response_target(end)?;
                let response = redirect(&login_url(pending.request()), end)?;
                target.check()?;
                Ok(response)
            }
            BrowserOidcAuthorization::Rejected(rejected) => {
                state.renderer.rejected(rejected).map_err(Into::into)
            }
        }
    }
    .await;
    result.unwrap_or_else(|e| state.views.failure(&e, None))
}
async fn provider(
    state: &BrowserState,
    request: &str,
    selected: &str,
    end: Instant,
) -> Result<Response, Error> {
    let verifier = match &state.backend {
        Backend::Postgres {
            upstream: Some(verifier),
            ..
        }
        | Backend::Sqlite {
            upstream: Some(verifier),
            ..
        } => verifier,
        _ => return Err(Error::Input(StatusCode::BAD_REQUEST)),
    };
    if !verifier
        .browser_options(end)?
        .iter()
        .any(|p| p.id == selected)
    {
        return Err(Error::Input(StatusCode::BAD_REQUEST));
    }
    let continuation = FlowContinuation::OAuth {
        provider_id: selected.to_owned(),
        request_id: request.to_owned(),
    };
    let issued = state
        .control
        .begin_upstream_login(verifier, continuation, end)
        .await?;
    let cookie = upstream_login_flow_cookie(&issued, state.config.cookie_secure)?;
    let mut response = redirect(issued.location().as_str(), end)?;
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    issued.check()?;
    Ok(response)
}
async fn login(State(state): State<Arc<BrowserState>>, request: Request) -> Response {
    if request.method() == Method::HEAD {
        return head_rejected();
    }
    let Some(end) = Instant::now().checked_add(state.config.request_timeout) else {
        return views::unavailable();
    };
    let post = request.method() == Method::POST;
    let fields = match forms::read(
        request,
        false,
        state.config.body_bytes.get().min(16 * 1024),
        end,
    )
    .await
    {
        Ok(fields) => fields,
        Err(e) => return state.views.failure(&e, None),
    };
    let id = fields.get("id");
    let info = match state.load(id, end).await {
        Ok(Some(info)) => info,
        Ok(None) => {
            return state
                .views
                .failure(&Error::Input(StatusCode::BAD_REQUEST), None);
        }
        Err(e) => return state.views.failure(&e, None),
    };
    let target = match info.response_target(end) {
        Ok(t) => t,
        Err(e) => return state.views.failure(&e.into(), None),
    };
    let result = async {
        let options = state.options(end)?;
        match fields.optional("login_method") {
            Some("oidc") => {
                if [
                    "challenge_token",
                    "username",
                    "password",
                    "new_password",
                    "confirm_password",
                    "code",
                    "cf-turnstile-response",
                    "g-recaptcha-response",
                ]
                .iter()
                .any(|key| fields.optional(key).is_some())
                {
                    return Err(Error::Input(StatusCode::BAD_REQUEST));
                }
                return provider(&state, id, fields.get("provider"), end).await;
            }
            Some("local" | "") | None => {}
            _ => return Err(Error::Input(StatusCode::BAD_REQUEST)),
        }
        if fields.optional("provider").is_some() {
            return Err(Error::Input(StatusCode::BAD_REQUEST));
        }
        if !post {
            if state.local().is_none() && options.len() == 1 {
                return provider(&state, id, &options[0].id, end).await;
            }
            return state.views.login(
                id,
                target.origin(),
                state
                    .local()
                    .map(|owner| owner.presentation(None))
                    .transpose()?,
                &options,
                None,
                end,
            );
        }
        let owner = state.local().ok_or(ControlError::Unavailable)?;
        let binding = LocalAuthBinding::OauthAuthorize(id.as_bytes());
        let factor_attempt =
            fields.optional("challenge_token").is_some() && fields.optional("code").is_some();
        let step = if let Some(challenge) = fields.optional("challenge_token") {
            if fields.optional("username").is_some() || fields.optional("password").is_some() {
                return Err(Error::Input(StatusCode::BAD_REQUEST));
            }
            match (
                fields.optional("new_password"),
                fields.optional("confirm_password"),
                fields.optional("code"),
            ) {
                (Some(password), Some(confirm), None)
                    if password == confirm
                        && password.len() <= LOCAL_PASSWORD_MAX_BYTES
                        && password.chars().count() >= 15 =>
                {
                    owner
                        .password_change(challenge, binding, password, end)
                        .await?
                }
                (None, None, Some(code)) if !code.is_empty() && code.len() <= 64 => {
                    owner.mfa(challenge, binding, code, end).await?
                }
                _ => return Err(Error::Input(StatusCode::BAD_REQUEST)),
            }
        } else {
            if ["new_password", "confirm_password", "code"]
                .iter()
                .any(|k| fields.optional(k).is_some())
            {
                return Err(Error::Input(StatusCode::BAD_REQUEST));
            }
            let captcha = captcha_token(&fields, owner.challenge().as_ref())?;
            owner
                .begin(
                    fields.get("username"),
                    fields.get("password"),
                    captcha,
                    binding,
                    end,
                )
                .await?
        };
        match step {
            LocalAuthStep::Pending(pending) => {
                let denied = factor_attempt.then_some(Error::Login(LoginError::Denied));
                state
                    .views
                    .pending(id, target.origin(), &pending, denied.as_ref(), end)
            }
            LocalAuthStep::Complete(mut login) => {
                // Take the only presentation owner synchronously before constructing the SQL future.
                let recovery = login.take_recovery_codes();
                let prepared = PreparedOidcLogin::try_from(login)
                    .map_err(|_| Error::Authorization(OidcAuthorizationError::InvalidLogin))?;
                let authorized = state.complete(id, prepared, end).await?;
                match recovery {
                    Some(codes) => state
                        .renderer
                        .recovery(authorized, codes, end)
                        .map_err(Into::into),
                    None => state
                        .renderer
                        .authorized(authorized, end)
                        .map_err(Into::into),
                }
            }
        }
    }
    .await;
    match result {
        Ok(response) => match target.check() {
            Ok(()) => response,
            Err(e) => state.views.failure(&e.into(), None),
        },
        Err(error) => {
            if !retryable(&error) {
                return state.views.failure(&error, Some(id));
            }
            let retry = async {
                gate(end)?;
                let owner = state.local().ok_or(ControlError::Unavailable)?;
                if let Some(challenge) = fields.optional("challenge_token") {
                    let pending = owner
                        .load(
                            challenge,
                            LocalAuthBinding::OauthAuthorize(id.as_bytes()),
                            end,
                        )
                        .await?;
                    state
                        .views
                        .pending(id, target.origin(), &pending, Some(&error), end)
                } else {
                    let options = state.options(end)?;
                    state.views.login(
                        id,
                        target.origin(),
                        Some(owner.presentation(Some(&error))?),
                        &options,
                        Some((&error, fields.get("username"))),
                        end,
                    )
                }
            }
            .await;
            match retry {
                Ok(response) => match target.check() {
                    Ok(()) => response,
                    Err(e) => state.views.failure(&e.into(), None),
                },
                Err(e) => state.views.failure(&e, Some(id)),
            }
        }
    }
}
fn head_rejected() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
    super::oauth_response::privacy_headers(&mut response);
    response
}
fn captcha_token<'a>(
    fields: &'a forms::Fields,
    challenge: Option<&LocalCaptchaChallenge>,
) -> Result<Option<&'a str>, Error> {
    let turnstile = fields.optional("cf-turnstile-response");
    let recaptcha = fields.optional("g-recaptcha-response");
    match (challenge.map(|c| c.provider()), turnstile, recaptcha) {
        (_, Some(_), Some(_))
        | (Some(LocalCaptchaProvider::Turnstile), _, Some(_))
        | (Some(LocalCaptchaProvider::Recaptcha), Some(_), _) => {
            Err(Error::Input(StatusCode::BAD_REQUEST))
        }
        (Some(LocalCaptchaProvider::Turnstile), value, None)
        | (Some(LocalCaptchaProvider::Recaptcha), None, value) => Ok(value),
        (None, None, None) => Ok(None),
        _ => Err(Error::Input(StatusCode::BAD_REQUEST)),
    }
}
fn retryable(error: &Error) -> bool {
    matches!(
        error,
        Error::Input(_)
            | Error::Login(
                LoginError::Denied
                    | LoginError::InvalidPassword
                    | LoginError::CaptchaRequired(_)
                    | LoginError::RateLimited(_)
            )
    )
}
