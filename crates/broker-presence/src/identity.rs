//! `GET /v1/identity`: who a bearer names. Graphit Code checks a service credential with it
//! before an installation signs in with that credential.
use crate::http::{Authenticated, Ingress, finish, no_store, within};
use axum::{
    Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{Accept, Control, Error};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Broker JWTs, local bearers (`gb_at_`, `gb_sc_`) of `audience` and indexing job tokens
/// (`gb_ij_`) are accepted.
pub struct IdentityHttpConfig {
    pub audience: String,
    pub request_timeout: Duration,
}

/// The answer, mirrored by graphit-code (`graphit-auth/src/profile_manager/broker_service.rs`).
#[derive(Serialize)]
struct IdentityWire<'a> {
    issuer: &'a str,
    subject: &'a str,
    username: Option<&'a str>,
    name: Option<&'a str>,
    organization: Option<&'a str>,
    teams: &'a [String],
    /// `service` for a service identity, otherwise `person`.
    kind: &'static str,
    /// Seconds until the bearer expires.
    expires_in: u64,
}

struct IdentityState {
    control: Arc<Control>,
    accept: Accept,
    timeout: Duration,
}
impl Ingress for IdentityState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

pub fn identity_router(control: Arc<Control>, config: IdentityHttpConfig) -> Result<Router, Error> {
    if config.audience.trim().is_empty() || !crate::http::valid_timeout(config.request_timeout) {
        return Err(Error::configuration());
    }
    let state = IdentityState {
        control,
        accept: Accept {
            native: true,
            local: Some(config.audience),
            // An indexing job's daemon signs in to the Broker with its job token, which names
            // the bot (a service identity) until the job ends.
            indexing_job: true,
            ..Accept::default()
        },
        timeout: config.request_timeout,
    };
    Ok(finish(Router::new().route(
        "/v1/identity",
        get(identity).with_state(Arc::new(state)),
    )))
}

async fn identity(
    State(state): State<Arc<IdentityState>>,
    Authenticated(principal): Authenticated,
) -> Result<Response, Error> {
    within(state.timeout, async {
        let expires_in = principal
            .expires_at()
            .duration_since(SystemTime::now())
            .map_err(|_| Error::unauthorized())?
            .as_secs();
        let body = IdentityWire {
            issuer: principal.issuer(),
            subject: principal.subject(),
            username: principal.username(),
            name: principal.display_name(),
            organization: principal.organization(),
            teams: principal.teams(),
            kind: if principal.is_service() {
                "service"
            } else {
                "person"
            },
            expires_in,
        };
        Ok(no_store(Json(body).into_response()))
    })
    .await
}
