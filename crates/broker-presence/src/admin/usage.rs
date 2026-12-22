//! The console's usage dashboard: what the Graphit installations reported over the last
//! `days` days (default 30). Needs `configuration.read`, like the usage settings.
use super::{AdminState, ok, respond};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    response::Response,
    routing::get,
};
use broker_control::{Error, SystemAction};
use std::sync::Arc;

pub(super) fn routes(router: Router<Arc<AdminState>>) -> Router<Arc<AdminState>> {
    router.route("/admin/api/v1/usage", get(summary))
}

fn days(raw: Option<&str>) -> Result<u32, Error> {
    let invalid = || Error::invalid("invalid_query", "days must be a number from 1 to 366");
    let mut days = 30;
    for (key, value) in form_urlencoded::parse(raw.unwrap_or("").as_bytes()) {
        match key.as_ref() {
            "days" => {
                days = value
                    .parse::<u32>()
                    .ok()
                    .filter(|d| (1..=366).contains(d))
                    .ok_or_else(invalid)?;
            }
            _ => return Err(invalid()),
        }
    }
    Ok(days)
}

async fn summary(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let days = days(request.uri().query());
    respond(&state, &headers, async {
        state
            .allowed(&headers, SystemAction::ConfigurationRead)
            .await?;
        let summary = state.control.usage_summary(days?).await?;
        let bytes = state.encode(&summary, || {
            Error::internal("usage_read_failed", "Could not read usage")
        })?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn days_are_bounded() {
        assert_eq!(super::days(None).unwrap(), 30);
        assert_eq!(super::days(Some("days=7")).unwrap(), 7);
        for bad in ["days=0", "days=367", "days=x", "other=1"] {
            assert!(super::days(Some(bad)).is_err(), "{bad}");
        }
    }
}
