//! Local administrator sign-in: the login page, its options, and the password, password
//! change and MFA steps that end in an admin cookie session.
use crate::admin::{
    AdminCookieHttpConfig, admin_cookie_header, error_body, failure, request_id, response,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::{any, get, post},
};
use broker_control::{
    Control, Error, ErrorKind, LocalAuthStage, LocalAuthStep, LocalCaptchaChallenge, LocalLogin,
    LoginError, UpstreamBrowserOption,
};
use broker_security::{LOCAL_PASSWORD_MAX_BYTES, LocalAuthBinding, LocalAuthPurpose};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    io::Write,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug)]
pub struct AdminLocalLoginHttpConfig {
    pub body_bytes: NonZeroUsize,
    pub response_json_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub cookie: Option<AdminCookieHttpConfig>,
}
struct LoginState {
    control: Arc<Control>,
    local: Option<Arc<LocalLogin>>,
    config: AdminLocalLoginHttpConfig,
}
impl LoginState {
    fn challenge(&self) -> Option<LocalCaptchaChallenge> {
        self.local
            .as_ref()
            .and_then(|local| local.challenge(LocalAuthPurpose::AdminLogin))
    }
    fn next_challenge(&self) -> Result<Option<LocalCaptchaChallenge>, Error> {
        match &self.local {
            Some(local) => local.next_password_challenge(LocalAuthPurpose::AdminLogin),
            None => Ok(None),
        }
    }
    fn browser_options(&self, end: Instant) -> Result<Vec<UpstreamBrowserOption>, Error> {
        match self.control.upstream() {
            Some(upstream) => upstream.browser_options(end).map_err(|_| Error::deadline()),
            None => Ok(Vec::new()),
        }
    }
    fn local(&self) -> Result<&LocalLogin, LoginError> {
        self.local.as_deref().ok_or_else(|| {
            LoginError::Failed(Error::unavailable(
                "administration_unavailable",
                "Administration unavailable",
            ))
        })
    }
}
/// The admin login page and its local and upstream sign-in steps. Without `local`, only the
/// page and its options are served.
pub fn admin_local_login_router(
    control: Arc<Control>,
    config: AdminLocalLoginHttpConfig,
    local: Option<Arc<LocalLogin>>,
) -> Result<Router, Error> {
    let valid = crate::http::valid_timeout(config.request_timeout)
        && (local.is_none()
            || config
                .cookie
                .is_some_and(|cookie| crate::admin::valid_cookie_ttl(cookie.ttl)));
    if !valid {
        return Err(Error::invalid(
            "configuration",
            "invalid admin login settings",
        ));
    }
    Ok(Router::new()
        .route(
            "/admin",
            get(|| async { axum::response::Redirect::permanent("/admin/") }),
        )
        .route("/admin/", get(page))
        // The console routes in the browser; a reload or a shared link on any page gets it too.
        .route("/admin/{*page}", any(page))
        .route("/admin/api/v1/login-options", get(options))
        .route("/admin/auth/local", post(password))
        .route("/admin/auth/local/continue", post(continuation))
        .layer(DefaultBodyLimit::max(config.body_bytes.get()))
        .with_state(Arc::new(LoginState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            local,
            config,
        })))
}

struct ProtectedString(Zeroizing<String>);
impl<'de> Deserialize<'de> for ProtectedString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|value| Self(Zeroizing::new(value)))
    }
}
fn present_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ProtectedString>, D::Error> {
    ProtectedString::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordInput {
    username: String,
    password: ProtectedString,
    #[serde(default, deserialize_with = "present_secret")]
    captcha_token: Option<ProtectedString>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContinuationInput {
    challenge_token: ProtectedString,
    #[serde(default, deserialize_with = "present_secret")]
    new_password: Option<ProtectedString>,
    #[serde(default, deserialize_with = "present_secret")]
    code: Option<ProtectedString>,
}
/// A login step's failure: a sign-in error, an unreadable request, or a cookie issuance error.
enum StepError {
    Login(LoginError),
    Input(StatusCode),
    Cookie(Error),
}
impl From<LoginError> for StepError {
    fn from(value: LoginError) -> Self {
        Self::Login(value)
    }
}
impl From<Error> for StepError {
    fn from(value: Error) -> Self {
        Self::Login(LoginError::Failed(value))
    }
}
fn ensure(original: Instant) -> Result<(), StepError> {
    if Instant::now() >= original {
        Err(Error::deadline().into())
    } else {
        Ok(())
    }
}
async fn input<T: for<'de> Deserialize<'de>>(
    request: Request,
    original: Instant,
) -> Result<T, StepError> {
    ensure(original)?;
    let result = tokio::time::timeout_at(original.into(), Json::<T>::from_request(request, &()))
        .await
        .map_err(|_| Error::deadline())?;
    ensure(original)?;
    // The native wire contract treats JSON data/schema rejection as 400.
    let Json(value) = result.map_err(|error| {
        StepError::Input(match error.status() {
            StatusCode::UNPROCESSABLE_ENTITY => StatusCode::BAD_REQUEST,
            status => status,
        })
    })?;
    Ok(value)
}
struct ResponseBytes {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for ResponseBytes {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if input.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("administrative response limit"));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn serialized<T: Serialize>(
    value: &T,
    limit: usize,
    original: Instant,
) -> Result<Vec<u8>, StepError> {
    ensure(original)?;
    let mut writer = ResponseBytes {
        bytes: Vec::new(),
        limit,
    };
    let result = serde_json::to_writer(&mut writer, value);
    ensure(original)?;
    result.map_err(|_| Error::invalid("configuration", "response limit"))?;
    Ok(writer.bytes)
}
fn denied(id: &str, continuing: bool) -> Response {
    error_body(
        StatusCode::UNAUTHORIZED,
        if continuing {
            "local_login_step_failed"
        } else {
            "local_login_failed"
        },
        "The local Broker credentials or challenge are invalid",
        id,
    )
}
fn limited(duration: Duration, id: &str) -> Response {
    let mut response = error_body(
        StatusCode::TOO_MANY_REQUESTS,
        "authentication_rate_limited",
        "Local authentication is rate limited",
        id,
    );
    let seconds = duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() != 0))
        .max(1);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}
fn error(error: StepError, id: &str, continuing: bool, original: Instant, cap: usize) -> Response {
    match error {
        StepError::Login(LoginError::Denied) => denied(id, continuing),
        StepError::Login(LoginError::RateLimited(duration)) => limited(duration, id),
        StepError::Login(LoginError::InvalidPassword) => error_body(
            StatusCode::BAD_REQUEST,
            "local_login_step_failed",
            "The new password is invalid or unchanged",
            id,
        ),
        StepError::Login(LoginError::CaptchaRequired(challenge)) => {
            let value = serde_json::json!({"error":{"code":"captcha_required","message":"Local authentication requires CAPTCHA"},"captcha":challenge});
            match serialized(&value, cap, original) {
                Ok(bytes) => response(StatusCode::FORBIDDEN, bytes, id),
                Err(_) => failure(&Error::deadline(), id),
            }
        }
        StepError::Login(LoginError::Failed(error)) => match error.code {
            "authentication_unavailable" => error_body(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_unavailable",
                "Local authentication is unavailable",
                id,
            ),
            "administration_unavailable" => error_body(
                StatusCode::SERVICE_UNAVAILABLE,
                "administration_unavailable",
                "Administration unavailable",
                id,
            ),
            "mfa" | "password_hashing" | "invalid_password" => error_body(
                StatusCode::INTERNAL_SERVER_ERROR,
                "local_login_failed",
                "Could not complete local login",
                id,
            ),
            _ => failure(&error, id),
        },
        StepError::Cookie(error) if error.kind == ErrorKind::Unauthenticated => {
            denied(id, continuing)
        }
        StepError::Cookie(error) => failure(&error, id),
        StepError::Input(StatusCode::PAYLOAD_TOO_LARGE) => error_body(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body is too large",
            id,
        ),
        StepError::Input(status) => error_body(
            StatusCode::BAD_REQUEST,
            if status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                "invalid_json"
            } else {
                "invalid_request"
            },
            "Invalid local login request",
            id,
        ),
    }
}
fn original(state: &LoginState) -> Instant {
    Instant::now() + state.config.request_timeout
}
async fn options(State(state): State<Arc<LoginState>>, request: Request) -> Response {
    let end = original(&state);
    let id = match request_id(request.headers()) {
        Ok(id) => id,
        Err(error) => return failure(&error, ""),
    };
    let head = request.method() == Method::HEAD;
    let result = (|| -> Result<Response, StepError> {
        #[derive(Serialize)]
        struct Options<'a> {
            oidc_providers: Vec<UpstreamBrowserOption>,
            local: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            captcha: Option<&'a LocalCaptchaChallenge>,
        }
        let challenge = state.next_challenge()?;
        let bytes = serialized(
            &Options {
                oidc_providers: state.browser_options(end)?,
                local: state.local.is_some(),
                captcha: challenge.as_ref(),
            },
            state.config.response_json_bytes.get(),
            end,
        )?;
        let response = response(StatusCode::OK, bytes, &id);
        ensure(end)?;
        Ok(response)
    })();
    let mut response = match result {
        Ok(response) => response,
        Err(value) => error(
            value,
            &id,
            false,
            end,
            state.config.response_json_bytes.get(),
        ),
    };
    if head {
        *response.body_mut() = Body::empty();
    }
    response
}
async fn page(State(state): State<Arc<LoginState>>, request: Request) -> Response {
    let end = original(&state);
    let id = match request_id(request.headers()) {
        Ok(id) => id,
        Err(e) => return failure(&e, ""),
    };
    // API and sign-in paths that matched no route, and any other method than a page read, stay
    // JSON 404s: an unmounted `POST /admin/auth/logout` is not found, not a page.
    let path = request.uri().path();
    let read = matches!(*request.method(), Method::GET | Method::HEAD);
    if !read || path.starts_with("/admin/api/") || path.starts_with("/admin/auth/") {
        return error_body(StatusCode::NOT_FOUND, "not_found", "no such route", &id);
    }
    let provider = state.challenge().map(|challenge| challenge.provider());
    use broker_control::LocalCaptchaProvider;
    let (scripts, frames, connect) = match provider {
        None => ("", "'none'", ""),
        Some(LocalCaptchaProvider::Turnstile) => (
            " https://challenges.cloudflare.com",
            "https://challenges.cloudflare.com",
            "",
        ),
        Some(LocalCaptchaProvider::Recaptcha) => (
            " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/",
            "https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/",
            " https://www.google.com/recaptcha/",
        ),
    };
    let mut response = response(StatusCode::OK, Vec::new(), &id);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    let csp = format!(
        "default-src 'self'; script-src 'unsafe-inline'{scripts}; style-src 'unsafe-inline'; font-src data:; connect-src 'self'{connect}; img-src 'self' data:; frame-src {frames}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    let Ok(csp) = HeaderValue::from_str(&csp) else {
        return failure(
            &Error::internal("configuration", "invalid page policy"),
            &id,
        );
    };
    headers.insert("content-security-policy", csp);
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    if request.method() != Method::HEAD {
        *response.body_mut() = Body::from(include_str!("../assets/admin/index.html"));
    }
    if Instant::now() >= end {
        return failure(&Error::deadline(), &id);
    }
    response
}
async fn password(State(state): State<Arc<LoginState>>, request: Request) -> Response {
    login(state, request, false).await
}
async fn continuation(State(state): State<Arc<LoginState>>, request: Request) -> Response {
    login(state, request, true).await
}
async fn login(state: Arc<LoginState>, request: Request, continuing: bool) -> Response {
    let end = original(&state);
    let id = match request_id(request.headers()) {
        Ok(id) => id,
        Err(error) => return failure(&error, ""),
    };
    if state.local.is_none() {
        return error_body(
            StatusCode::SERVICE_UNAVAILABLE,
            "administration_unavailable",
            "Administration unavailable",
            &id,
        );
    };
    let result = async {
        let local = state.local()?;
        let control = &state.control;
        let binding = LocalAuthBinding::AdminLogin;
        let step = if continuing {
            let input: ContinuationInput = input(request, end).await?;
            let new = input
                .new_password
                .as_ref()
                .filter(|value| !value.0.is_empty());
            let code = input.code.as_ref().filter(|value| !value.0.is_empty());
            let challenge = &input.challenge_token.0;
            match (new, code) {
                (Some(password), None) => {
                    if password.0.len() > LOCAL_PASSWORD_MAX_BYTES
                        || password.0.chars().count() < 15
                    {
                        return Err(StepError::Input(StatusCode::BAD_REQUEST));
                    }
                    within(
                        end,
                        local.change_password(control, challenge, binding, &password.0),
                    )
                    .await?
                }
                (None, Some(code)) => {
                    within(end, local.mfa(control, challenge, binding, &code.0)).await?
                }
                _ => return Err(StepError::Input(StatusCode::BAD_REQUEST)),
            }
        } else {
            let input: PasswordInput = input(request, end).await?;
            let captcha = input.captcha_token.as_ref().map(|s| s.0.as_str());
            within(
                end,
                local.password(
                    control,
                    &input.username,
                    &input.password.0,
                    captcha,
                    binding,
                ),
            )
            .await?
        };
        finish(&state, local, step, end, &id).await
    }
    .await;
    match result {
        Ok(response) => response,
        Err(value) => error(value, &id, continuing, end, state.config.body_bytes.get()),
    }
}
/// Runs a login step until `end`, plus the grace that lets its own transactions report
/// whether a COMMIT was sent.
async fn within<T>(
    end: Instant,
    work: impl Future<Output = Result<T, LoginError>>,
) -> Result<T, LoginError> {
    tokio::time::timeout_at((end + crate::http::COMMIT_GRACE).into(), work)
        .await
        .unwrap_or_else(|_| Err(LoginError::Failed(Error::deadline())))
}
async fn finish(
    state: &LoginState,
    local: &LocalLogin,
    step: LocalAuthStep,
    end: Instant,
    id: &str,
) -> Result<Response, StepError> {
    match step {
        LocalAuthStep::Pending(pending) => {
            #[derive(Serialize)]
            struct Pending<'a> {
                status: &'static str,
                challenge_token: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                secret: Option<&'a str>,
                #[serde(skip_serializing_if = "Option::is_none")]
                otpauth_uri: Option<&'a str>,
                #[serde(skip_serializing_if = "Option::is_none")]
                qr_code_data_url: Option<&'a str>,
            }
            let enrollment = pending.enrollment();
            let status = match pending.stage() {
                LocalAuthStage::PasswordChange => "password-change",
                LocalAuthStage::Mfa => "mfa",
                LocalAuthStage::Enrollment => "mfa-enrollment",
            };
            let bytes = serialized(
                &Pending {
                    status,
                    challenge_token: pending.challenge(),
                    secret: enrollment.map(|value| value.secret()),
                    otpauth_uri: enrollment.map(|value| value.otpauth_uri()),
                    qr_code_data_url: enrollment.map(|value| value.qr_data_url()),
                },
                state.config.body_bytes.get(),
                end,
            )?;
            ensure(end)?;
            Ok(response(StatusCode::OK, bytes, id))
        }
        LocalAuthStep::Complete(mut login) => {
            // Recovery codes are shown once, in this response.
            let codes = login.take_recovery_codes();
            let config = state.config.cookie.ok_or_else(|| {
                Error::unavailable("administration_unavailable", "Administration unavailable")
            })?;
            let cookie = state
                .control
                .issue_local_admin_cookie(&login, local.mfa_required(), config.ttl)
                .await
                .map_err(StepError::Cookie)?;
            let (status, bytes) = if let Some(codes) = &codes {
                #[derive(Serialize)]
                struct Completed<'a> {
                    status: &'static str,
                    recovery_codes: Vec<&'a str>,
                }
                (
                    StatusCode::OK,
                    serialized(
                        &Completed {
                            status: "complete",
                            recovery_codes: codes.iter().collect(),
                        },
                        state.config.body_bytes.get(),
                        end,
                    )?,
                )
            } else {
                (StatusCode::NO_CONTENT, Vec::new())
            };
            let header = admin_cookie_header(&cookie, config.secure).map_err(StepError::Cookie)?;
            let mut response = response(status, bytes, id);
            response.headers_mut().insert(header::SET_COOKIE, header);
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_credentials_reject_null_duplicate_unknown_and_wrong_types() {
        let valid: PasswordInput = serde_json::from_str(
            r#"{"username":"alice","password":"  exact fixture content  ","captcha_token":""}"#,
        )
        .unwrap();
        assert!(valid.password.0.starts_with("  ") && valid.password.0.ends_with("  "));
        for value in [
            r#"{"username":"alice","username":"bob","password":"fixture"}"#,
            r#"{"username":"alice","password":"fixture","password":"second"}"#,
            r#"{"username":"alice","password":"fixture","purpose":"admin-login"}"#,
            r#"{"username":"alice","password":null}"#,
            r#"{"username":"alice","password":[]}"#,
            r#"{"username":"alice","password":"fixture","captcha_token":null}"#,
            r#"{"username":"alice","password":"fixture"} {}"#,
        ] {
            assert!(serde_json::from_str::<PasswordInput>(value).is_err());
        }
        for value in [
            r#"{"challenge_token":"fixture","code":null}"#,
            r#"{"challenge_token":"fixture","new_password":null}"#,
            r#"{"challenge_token":"fixture","code":"123456","code":"654321"}"#,
            r#"{"challenge_token":"fixture","code":"123456","binding":"other"}"#,
            r#"{"challenge_token":0,"code":"123456"}"#,
        ] {
            assert!(serde_json::from_str::<ContinuationInput>(value).is_err());
        }
    }
    #[tokio::test]
    async fn mature_json_extractor_keeps_media_and_original_failures_finite() {
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(r#"{"username":"alice","password":"fixture"}"#))
            .unwrap();
        assert!(matches!(
            input::<PasswordInput>(request, Instant::now() + Duration::from_secs(1)).await,
            Err(StepError::Input(StatusCode::UNSUPPORTED_MEDIA_TYPE))
        ));
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"alice","password":"fixture"}"#))
            .unwrap();
        assert!(matches!(
            input::<PasswordInput>(request, Instant::now()).await,
            Err(StepError::Login(LoginError::Failed(e))) if e.code == "deadline"
        ));
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"alice","password":null}"#))
            .unwrap();
        assert!(matches!(
            input::<PasswordInput>(request, Instant::now() + Duration::from_secs(1)).await,
            Err(StepError::Input(StatusCode::BAD_REQUEST))
        ));
    }
    #[tokio::test]
    async fn synchronous_json_rejection_crossing_original_returns_deadline() {
        struct LateRejectedData;
        impl<'de> Deserialize<'de> for LateRejectedData {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                let _data = String::deserialize(decoder)?;
                std::thread::sleep(Duration::from_millis(20));
                Err(serde::de::Error::custom("bounded data rejection"))
            }
        }
        let request = Request::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#""bounded data""#))
            .unwrap();
        assert!(matches!(
            input::<LateRejectedData>(request, Instant::now() + Duration::from_millis(10)).await,
            Err(StepError::Login(LoginError::Failed(e))) if e.code == "deadline"
        ));
    }
    #[test]
    fn synchronous_response_cap_rejection_crossing_original_returns_deadline() {
        struct LateResponseData;
        impl Serialize for LateResponseData {
            fn serialize<S: serde::Serializer>(&self, encoder: S) -> Result<S::Ok, S::Error> {
                std::thread::sleep(Duration::from_millis(20));
                encoder.serialize_str("bounded data")
            }
        }
        assert!(matches!(
            serialized(
                &LateResponseData,
                4,
                Instant::now() + Duration::from_millis(10)
            ),
            Err(StepError::Login(LoginError::Failed(e))) if e.code == "deadline"
        ));
    }
    #[test]
    fn response_serialization_is_bounded_and_never_renews_original() {
        let value = serde_json::json!({"test":"bounded data"});
        assert!(matches!(
            serialized(&value, 4, Instant::now() + Duration::from_secs(1)),
            Err(StepError::Login(LoginError::Failed(e))) if e.code == "configuration"
        ));
        assert!(matches!(
            serialized(&value, 1024, Instant::now()),
            Err(StepError::Login(LoginError::Failed(e))) if e.code == "deadline"
        ));
    }
}
