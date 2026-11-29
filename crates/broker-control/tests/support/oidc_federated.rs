//! Real H1 → Broker grant composition shared by Control and native HTTP tests.
use crate::{
    browser::BrowserIssuer,
    oidc::{OidcFixture, RESOURCE},
    support::deadline,
};
use broker_control::{
    FlowContinuation, OidcAuthorizationCode, OidcAuthorizationInput, PendingOidcAuthorization,
    UpstreamBearerVerifier, UpstreamLogin, UpstreamLoginCallback,
};
#[allow(unused_imports, reason = "each contract uses a different subset")]
pub use broker_test_support::browser::{client, configured, register, verifier};

pub const REDIRECT: &str = "https://client.example/cb";
pub async fn registered(f: &OidcFixture) -> String {
    let r = f
        .control
        .register_oidc_client(br#"{"redirect_uris":["https://client.example/cb"],"token_endpoint_auth_method":"none","client_name":"W3 real public client"}"#)
        .await
        .unwrap();
    serde_json::to_value(r).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_owned()
}
pub async fn pending(f: &OidcFixture, client: &str) -> PendingOidcAuthorization {
    pending_with_bindings(f, client, "literal-state", "literal-nonce").await
}
pub async fn pending_with_bindings(
    f: &OidcFixture,
    client: &str,
    state: &str,
    nonce: &str,
) -> PendingOidcAuthorization {
    f.control
        .create_oidc_authorization(OidcAuthorizationInput {
            client_id: client,
            redirect_uri: REDIRECT,
            response_type: "code",
            scope: "openid profile email offline_access",
            state,
            nonce,
            code_challenge: "RqIZl4LIgn8KxW9QO-nTnv7pf0CnNrksx9fF-CXP2FE",
            code_challenge_method: "S256",
            response_mode: Some("query"),
            resources: &[RESOURCE],
            prompts: &[],
        })
        .await
        .unwrap()
}
pub async fn proof(
    f: &OidcFixture,
    issuer: &BrowserIssuer,
    v: &UpstreamBearerVerifier,
    continuation: FlowContinuation,
) -> UpstreamLogin {
    let login = f.store.control(None);
    let issued = login
        .begin_upstream_login(v, continuation, deadline())
        .await
        .unwrap();
    let code = issuer.authorize(&issued).await;
    login
        .complete_upstream_login(
            v,
            issued.state(),
            issued.browser_binding(),
            UpstreamLoginCallback::Code(&code),
            deadline(),
        )
        .await
        .unwrap()
}
pub fn continuation(v: &UpstreamBearerVerifier, request: &str) -> FlowContinuation {
    FlowContinuation::OAuth {
        provider_id: v.browser_options(deadline()).unwrap()[0].id.clone(),
        request_id: request.into(),
    }
}
/// A code for an upstream login at `issuer`, completed by a provider that trusts `v`.
pub async fn code(
    f: &OidcFixture,
    issuer: &BrowserIssuer,
    v: &std::sync::Arc<UpstreamBearerVerifier>,
    client: &str,
) -> OidcAuthorizationCode {
    let p = pending(f, client).await;
    let login = proof(f, issuer, v, continuation(v, p.request())).await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_der();
    crate::oidc::provider(&f.store, &key, None, Some(v.clone()))
        .complete_upstream_oidc_authorization(login)
        .await
        .unwrap()
}
