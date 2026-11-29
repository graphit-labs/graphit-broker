//! LOCAL Device HTTP composition; SQL producers alone confer authority.
mod forms;
mod views;

use axum::http::Uri;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{MethodFilter, on, post},
};
use broker_control::{
    Control, LocalAuthStep, LocalCaptchaChallenge, LocalCaptchaProvider, LocalLogin, LoginError,
    PendingLocalAuth, oauth_error,
};
use broker_security::{LOCAL_PASSWORD_MAX_BYTES, LocalAuthBinding, LocalAuthPurpose};
use serde::Serialize;
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct OidcDeviceHttpConfig {
    pub verification_uri: Uri,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}
struct DeviceState {
    control: Arc<Control>,
    local: Option<Arc<LocalLogin>>,
    config: OidcDeviceHttpConfig,
    views: views::Views,
}
impl DeviceState {
    fn local(&self) -> Option<LocalOwner<'_>> {
        Some(LocalOwner {
            control: &self.control,
            local: self.local.as_deref()?,
        })
    }
}
/// The device authorization endpoint and its verification page. Without `local`, device
/// approval is disabled.
pub fn oidc_device_router(
    control: Arc<Control>,
    config: OidcDeviceHttpConfig,
    local: Option<Arc<LocalLogin>>,
) -> Result<Router, broker_control::Error> {
    let uri = &config.verification_uri;
    if !crate::http::valid_timeout(config.request_timeout)
        || isize::try_from(config.body_bytes.get()).is_err()
        || !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.host().is_none()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || uri.path() != "/oauth/device"
        || uri.query().is_some()
    {
        return Err(broker_control::Error::invalid(
            "configuration",
            "invalid device authorization settings",
        ));
    }
    Ok(Router::new()
        .route("/oauth/device/authorize", post(authorize))
        .route(
            "/oauth/device",
            on(MethodFilter::GET.or(MethodFilter::POST), browser),
        )
        .with_state(Arc::new(DeviceState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            local,
            config,
            views: views::Views::new()?,
        })))
}
/// Local sign-in for device approval.
struct LocalOwner<'a> {
    control: &'a Control,
    local: &'a LocalLogin,
}
impl LocalOwner<'_> {
    fn challenge(&self) -> Option<LocalCaptchaChallenge> {
        self.local.challenge(LocalAuthPurpose::DeviceApprove)
    }
    fn presentation(&self, error: Option<&Error>) -> Result<views::PasswordPresentation, Error> {
        let challenge = match error {
            Some(Error::Login(LoginError::CaptchaRequired(c))) => Some(c.clone()),
            _ => self
                .local
                .next_password_challenge(LocalAuthPurpose::DeviceApprove)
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

#[derive(Serialize)]
struct CodesWire<'a> {
    device_code: &'a str,
    user_code: &'a str,
    verification_uri: &'a str,
    verification_uri_complete: &'a str,
    expires_in: u64,
    interval: u64,
}
/// An RFC 8628 error; the grant is unavailable (503) when device sign-in is not offered.
pub(crate) fn failure(error: broker_control::Error) -> Response {
    if error.code == "device_unavailable" {
        return crate::http::no_store(crate::http::oauth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ));
    }
    crate::oauth_token::failure(error)
}
fn unavailable() -> broker_control::Error {
    broker_control::Error::unavailable("device_unavailable", "device sign-in is not offered")
}
async fn authorize(State(state): State<Arc<DeviceState>>, request: Request) -> Response {
    let timeout = state.config.request_timeout + crate::http::COMMIT_GRACE;
    crate::http::within(timeout, issue(&state, request))
        .await
        .unwrap_or_else(failure)
}
async fn issue(state: &DeviceState, request: Request) -> Result<Response, broker_control::Error> {
    if state.local().is_none() {
        return Err(unavailable());
    }
    let end = Instant::now() + state.config.request_timeout;
    let cap = state.config.body_bytes.get().min(16 * 1024);
    let query_len = request.uri().query().map_or(0, str::len);
    if query_len > cap {
        return Err(oauth_error("invalid_request"));
    }
    let parsed = crate::oauth_form::read(request, forms::API, end, cap - query_len).await?;
    let get = |key: &str| parsed.fields.get(key).map(|s| s.as_str());
    if parsed.authorization.is_some()
        || forms::API
            .iter()
            .any(|key| !["client_id", "scope"].contains(key) && get(key).is_some())
    {
        return Err(oauth_error("invalid_request"));
    }
    let codes = state
        .control
        .issue_device_code(get("client_id").unwrap_or(""), get("scope").unwrap_or(""))
        .await?;
    let verification_uri = state.config.verification_uri.to_string();
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("user_code", codes.user_code())
        .finish();
    let complete = format!("{verification_uri}?{query}");
    let response = Json(CodesWire {
        device_code: codes.device_code(),
        user_code: codes.user_code(),
        verification_uri: &verification_uri,
        verification_uri_complete: complete.as_str(),
        expires_in: codes.expires_in()?,
        interval: codes.interval_seconds(),
    })
    .into_response();
    Ok(crate::http::no_store(response))
}

#[derive(Debug)]
enum Error {
    Input(StatusCode),
    Failed(broker_control::Error),
    Login(LoginError),
}
impl From<broker_control::Error> for Error {
    fn from(e: broker_control::Error) -> Self {
        Self::Failed(e)
    }
}
impl From<broker_control::ControlError> for Error {
    fn from(e: broker_control::ControlError) -> Self {
        Self::Failed(e.into())
    }
}
impl From<LoginError> for Error {
    fn from(e: LoginError) -> Self {
        Self::Login(e)
    }
}
fn gate(end: Instant) -> Result<(), Error> {
    if Instant::now() >= end {
        Err(broker_control::Error::deadline().into())
    } else {
        Ok(())
    }
}
fn browser_url(code: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("user_code", code)
        .finish();
    format!("/oauth/device?{query}")
}
async fn browser(State(state): State<Arc<DeviceState>>, request: Request) -> Response {
    if request.method() == Method::HEAD {
        let mut response = Response::new(axum::body::Body::empty());
        crate::oauth_response::privacy_headers(&mut response);
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
        return response;
    }
    let end = Instant::now() + state.config.request_timeout;
    let Some(owner) = state.local() else {
        return state.views.failure(&unavailable().into());
    };
    let post = request.method() == Method::POST;
    let fields = match forms::read(request, state.config.body_bytes.get().min(16 * 1024), end).await
    {
        Ok(v) => v,
        Err(e) => return state.views.failure(&e),
    };
    let raw = fields.get("user_code");
    if !post && raw.is_empty() {
        return state
            .views
            .entry(None, end)
            .unwrap_or_else(|e| state.views.failure(&e));
    }
    let Some(code) = broker_control::normalize_device_user_code(raw) else {
        return state
            .views
            .entry(Some(&Error::Input(StatusCode::BAD_REQUEST)), end)
            .unwrap_or_else(|e| state.views.failure(&e));
    };
    let result = async {
        gate(end)?;
        if let Some(decision) = fields.optional("decision") {
            if fields.has_login_fields() {
                return Err(Error::Input(StatusCode::BAD_REQUEST));
            }
            let allow = match decision {
                "allow" => true,
                "deny" => false,
                _ => return Err(Error::Input(StatusCode::BAD_REQUEST)),
            };
            state
                .control
                .decide_device(
                    &code,
                    fields.get("client_id"),
                    fields.get("consent_secret"),
                    allow,
                )
                .await?;
            return state.views.decided(allow, end);
        }
        if fields.optional("consent_secret").is_some()
            || fields.optional("client_id").is_some()
            || !matches!(fields.optional("login_method"), None | Some("" | "local"))
        {
            return Err(Error::Input(StatusCode::BAD_REQUEST));
        }
        if !post {
            return state
                .views
                .login(&code, owner.presentation(None)?, None, end);
        }
        let binding = LocalAuthBinding::DeviceApprove(code.as_bytes());
        let factor_attempt =
            fields.optional("challenge_token").is_some() && fields.optional("code").is_some();
        let step = if let Some(challenge) = fields.optional("challenge_token") {
            if fields.optional("username").is_some()
                || fields.optional("password").is_some()
                || fields.optional("cf-turnstile-response").is_some()
                || fields.optional("g-recaptcha-response").is_some()
            {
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
                state.views.pending(&code, &pending, denied.as_ref(), end)
            }
            LocalAuthStep::Complete(login) => {
                let consent = state.control.prepare_device_consent(&code, login).await?;
                state.views.consent(consent, end)
            }
        }
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) if retryable(&error) => {
            let retry = async {
                gate(end)?;
                if let Some(challenge) = fields.optional("challenge_token") {
                    let pending = owner
                        .load(
                            challenge,
                            LocalAuthBinding::DeviceApprove(code.as_bytes()),
                            end,
                        )
                        .await?;
                    state.views.pending(&code, &pending, Some(&error), end)
                } else {
                    state.views.login(
                        &code,
                        owner.presentation(Some(&error))?,
                        Some((&error, fields.get("username"))),
                        end,
                    )
                }
            }
            .await;
            retry.unwrap_or_else(|e| state.views.failure(&e))
        }
        Err(e) => state.views.failure(&e),
    }
}
fn captcha_token<'a>(
    fields: &'a forms::Fields,
    challenge: Option<&LocalCaptchaChallenge>,
) -> Result<Option<&'a str>, Error> {
    let t = fields.optional("cf-turnstile-response");
    let r = fields.optional("g-recaptcha-response");
    match (challenge.map(|c| c.provider()), t, r) {
        (_, Some(_), Some(_))
        | (Some(LocalCaptchaProvider::Turnstile), _, Some(_))
        | (Some(LocalCaptchaProvider::Recaptcha), Some(_), _) => {
            Err(Error::Input(StatusCode::BAD_REQUEST))
        }
        (Some(LocalCaptchaProvider::Turnstile), v, None)
        | (Some(LocalCaptchaProvider::Recaptcha), None, v) => Ok(v),
        (None, None, None) => Ok(None),
        _ => Err(Error::Input(StatusCode::BAD_REQUEST)),
    }
}
fn retryable(e: &Error) -> bool {
    matches!(
        e,
        Error::Input(_)
            | Error::Login(
                LoginError::Denied
                    | LoginError::InvalidPassword
                    | LoginError::CaptchaRequired(_)
                    | LoginError::RateLimited(_)
            )
    )
}
