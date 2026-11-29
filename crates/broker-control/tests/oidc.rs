//! The OpenID Provider on every backend: authorization requests and codes, the token
//! endpoint's grants, refresh rotation and reuse, revocation, introspection, UserInfo,
//! logout, dynamic registration, the device grant and federated logins.
use broker_control::{
    BrowserOidcAuthorization, Error, FlowContinuation, OidcEndSessionInput, OidcRevocationInput,
    OidcTokenExchangeResult, UpstreamBearerVerifier, UpstreamLogin, UpstreamLoginCallback,
    normalize_device_user_code,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    browser::{self, BrowserIssuer},
    oidc::*,
};

backend_test!(
    authorization_requests_complete_once,
    browser_admission_rejects_to_the_redirect,
    codes_exchange_once_with_pkce,
    refresh_rotates_narrows_and_reuse_revokes_the_family,
    concurrent_refreshes_rotate_once_and_revoke_the_family,
    revocation_disposes_a_family_or_one_access_token,
    introspection_and_userinfo_read_live_grants,
    end_session_revokes_the_subject_and_client,
    dynamic_registration_adds_public_clients,
    device_grant_issues_after_consent,
    federated_logins_issue_and_refresh_while_trusted,
);

fn code(error: Error) -> &'static str {
    error.code
}
async fn issue(f: &Fixture, dynamic: bool, offline: bool) -> OidcTokenExchangeResult {
    let code = f.code(dynamic, offline).await;
    f.control
        .exchange_oidc_code(exchange(code.code(), dynamic))
        .await
        .unwrap()
}
async fn live_in_families(f: &Fixture) -> i64 {
    f.count(
        "SELECT count(*) FROM local_tokens WHERE family_id<>'' AND revoked_at IS NULL",
        &[],
    )
    .await
}

async fn authorization_requests_complete_once(backend: Backend) {
    let f = Fixture::on(backend).await;
    let pending = f
        .control
        .create_oidc_authorization(request(false, true))
        .await
        .unwrap();
    let info = f
        .control
        .load_oidc_authorization(pending.request())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(info.client_id(), "graphit-cli");
    assert_eq!(info.state(), "literal-state");
    assert_eq!(
        info.scopes(),
        ["openid", "profile", "email", "offline_access"]
    );
    // A sign-in bound to another request cannot complete this one.
    let other = f
        .control
        .create_oidc_authorization(request(true, false))
        .await
        .unwrap();
    let foreign = f.prepared(other.request()).await;
    assert_eq!(
        code(
            f.control
                .complete_oidc_authorization(pending.request(), foreign)
                .await
                .unwrap_err()
        ),
        "invalid_login"
    );
    let login = f.prepared(pending.request()).await;
    let issued = f
        .control
        .complete_oidc_authorization(pending.request(), login)
        .await
        .unwrap();
    assert_eq!(issued.amr(), ["pwd"]);
    assert_eq!(issued.info().nonce(), "literal-nonce");
    // A completed request neither loads nor completes again.
    assert!(
        f.control
            .load_oidc_authorization(pending.request())
            .await
            .unwrap()
            .is_none()
    );
    let again = f.prepared(pending.request()).await;
    assert_eq!(
        code(
            f.control
                .complete_oidc_authorization(pending.request(), again)
                .await
                .unwrap_err()
        ),
        "invalid_request"
    );
    assert_eq!(
        code(f.control.load_oidc_authorization("x").await.unwrap_err()),
        "invalid_request"
    );
    // A user disabled after signing in cannot complete.
    let pending = f
        .control
        .create_oidc_authorization(request(false, false))
        .await
        .unwrap();
    let login = f.prepared(pending.request()).await;
    f.exec(
        "UPDATE local_users SET enabled=0 WHERE username='alice'",
        &[],
    )
    .await;
    assert_eq!(
        code(
            f.control
                .complete_oidc_authorization(pending.request(), login)
                .await
                .unwrap_err()
        ),
        "invalid_login"
    );
    let mut unknown = request(true, false);
    unknown.client_id = "unknown-client";
    assert_eq!(
        code(
            f.control
                .create_oidc_authorization(unknown)
                .await
                .unwrap_err()
        ),
        "invalid_client"
    );
    f.close().await;
}

async fn browser_admission_rejects_to_the_redirect(backend: Backend) {
    let f = Fixture::on(backend).await;
    let mut input = request(false, false);
    input.scope = "profile";
    let BrowserOidcAuthorization::Rejected(rejected) =
        f.control.admit_oidc_authorization(input).await.unwrap()
    else {
        panic!("a request without openid is rejected to its redirect");
    };
    assert_eq!(rejected.code().as_str(), "invalid_scope");
    let target = rejected.into_target();
    assert_eq!(
        target.redirect_uri(),
        "http://localhost:49152/oauth/callback"
    );
    assert_eq!(target.state(), "literal-state");
    let mut input = request(false, false);
    input.prompts = &["none"];
    let BrowserOidcAuthorization::Rejected(rejected) =
        f.control.admit_oidc_authorization(input).await.unwrap()
    else {
        panic!("prompt=none needs a session the Broker never keeps");
    };
    assert_eq!(rejected.code().as_str(), "login_required");
    // An unregistered redirect is never a response target.
    let mut input = request(true, false);
    input.redirect_uri = "https://elsewhere.example/cb";
    assert_eq!(
        code(f.control.admit_oidc_authorization(input).await.unwrap_err()),
        "invalid_redirect"
    );
    assert!(matches!(
        f.control
            .admit_oidc_authorization(request(true, true))
            .await
            .unwrap(),
        BrowserOidcAuthorization::Pending(_)
    ));
    f.close().await;
}

async fn codes_exchange_once_with_pkce(backend: Backend) {
    let f = Fixture::on(backend).await;
    let issued = f.code(false, true).await;
    let mut wrong = exchange(issued.code(), false);
    wrong.code_verifier = Some("x123456789x123456789x123456789x123456789xyz");
    assert_eq!(
        code(f.control.exchange_oidc_code(wrong).await.unwrap_err()),
        "invalid_grant"
    );
    let mut wrong = exchange(issued.code(), false);
    wrong.redirect_uri = Some("http://localhost:1/oauth/callback");
    assert_eq!(
        code(f.control.exchange_oidc_code(wrong).await.unwrap_err()),
        "invalid_grant"
    );
    assert!(
        f.code_exists(issued.code()).await,
        "a refusal keeps the code"
    );
    let tokens = f
        .control
        .exchange_oidc_code(exchange(issued.code(), false))
        .await
        .unwrap();
    assert!(!f.code_exists(issued.code()).await);
    assert!(tokens.refresh_token().unwrap().starts_with("gb_rt_"));
    assert!((590..=600).contains(&tokens.expires_in().unwrap()));
    assert_eq!(tokens.scope(), "openid profile email offline_access");
    let id = claims(&f.issuer, tokens.id_token(), "graphit-cli");
    assert_eq!(id["sub"], issued.oidc_subject());
    assert_eq!(id["nonce"], "literal-nonce");
    assert_eq!(id["amr"], json!(["pwd"]));
    let access = claims(&f.issuer, tokens.access_token(), AUDIENCE);
    assert_eq!(access["preferred_username"], "alice");
    assert_eq!(access["groups"], json!(["engineering"]));
    assert_eq!(
        code(
            f.control
                .exchange_oidc_code(exchange(issued.code(), false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    // A dynamic client names its resource; without offline_access no refresh token.
    let dynamic = issue(&f, true, false).await;
    assert!(dynamic.refresh_token().is_none());
    let access = claims(&f.issuer, dynamic.access_token(), AUDIENCE);
    assert!(access["aud"].as_array().unwrap().contains(&json!(RESOURCE)));
    let mut password = exchange("x", false);
    password.grant_type = Some("password");
    assert_eq!(
        code(f.control.exchange_oidc_code(password).await.unwrap_err()),
        "unsupported_grant_type"
    );
    assert_eq!(f.tokens().await, 3);
    f.close().await;
}

async fn refresh_rotates_narrows_and_reuse_revokes_the_family(backend: Backend) {
    let f = Fixture::on(backend).await;
    let first = issue(&f, false, true).await;
    let r1 = first.refresh_token().unwrap();
    let second = f.control.refresh_oidc(refresh(r1, false)).await.unwrap();
    let r2 = second.refresh_token().unwrap();
    assert_ne!(r1, r2);
    let id = claims(&f.issuer, second.id_token(), "graphit-cli");
    assert_eq!(id["amr"], json!(["local-token"]));
    let mut narrow = refresh(r2, false);
    narrow.scope = Some("openid");
    let third = f.control.refresh_oidc(narrow).await.unwrap();
    assert_eq!(third.scope(), "openid");
    let r3 = third.refresh_token().unwrap();
    let mut wide = refresh(r3, false);
    wide.scope = Some("openid phone");
    assert_eq!(
        code(f.control.refresh_oidc(wide).await.unwrap_err()),
        "invalid_scope"
    );
    let mut foreign = refresh(r3, false);
    foreign.client_id = Some(DYNAMIC);
    foreign.resource = Some(RESOURCE);
    assert_eq!(
        code(f.control.refresh_oidc(foreign).await.unwrap_err()),
        "invalid_grant"
    );
    assert!(live_in_families(&f).await > 0);
    // Presenting a rotated token again revokes every generation, including the newest.
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(r1, false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    assert_eq!(live_in_families(&f).await, 0);
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(r3, false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    // A user changed after the grant cannot refresh it.
    let fresh = issue(&f, false, true).await;
    f.exec(
        "UPDATE local_users SET revision=revision+1 WHERE username='alice'",
        &[],
    )
    .await;
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(fresh.refresh_token().unwrap(), false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    f.close().await;
}

async fn concurrent_refreshes_rotate_once_and_revoke_the_family(backend: Backend) {
    let f = Fixture::on(backend).await;
    for _ in 0..3 {
        let issued = issue(&f, false, true).await;
        let raw = issued.refresh_token().unwrap();
        let attempts = [
            f.control.refresh_oidc(refresh(raw, false)),
            f.control.refresh_oidc(refresh(raw, false)),
            f.control.refresh_oidc(refresh(raw, false)),
        ];
        let results = futures_join(attempts).await;
        let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(winners.len(), 1, "exactly one rotation wins");
        for result in &results {
            if let Err(error) = result {
                assert_eq!(error.code, "invalid_grant");
            }
        }
        // The losers presented a consumed token: the winner's generation is revoked too.
        let newest = winners[0].refresh_token().unwrap();
        assert_eq!(
            code(
                f.control
                    .refresh_oidc(refresh(newest, false))
                    .await
                    .unwrap_err()
            ),
            "invalid_grant"
        );
        assert_eq!(live_in_families(&f).await, 0);
    }
    f.close().await;
}
async fn futures_join<F: Future>(futures: [F; 3]) -> [F::Output; 3] {
    let [a, b, c] = futures;
    let (a, b, c) = tokio::join!(a, b, c);
    [a, b, c]
}

async fn revocation_disposes_a_family_or_one_access_token(backend: Backend) {
    let f = Fixture::on(backend).await;
    let revoke = |token: &'static str, client: &'static str| OidcRevocationInput {
        token: Some(token),
        client_id: Some(client),
        token_type_hint: None,
        authorization: None,
    };
    let leak = |value: &str| -> &'static str { Box::leak(value.to_owned().into_boxed_str()) };
    let issued = issue(&f, false, true).await;
    let refresh_raw = leak(issued.refresh_token().unwrap());
    let access_raw = leak(issued.access_token());
    // Another client's token and unknown tokens succeed without effect.
    f.control
        .revoke_oidc(revoke(refresh_raw, DYNAMIC))
        .await
        .unwrap();
    f.control
        .revoke_oidc(revoke("gb_rt_unknown", "graphit-cli"))
        .await
        .unwrap();
    f.control.oidc_userinfo(access_raw).await.unwrap();
    f.control
        .revoke_oidc(revoke(refresh_raw, "graphit-cli"))
        .await
        .unwrap();
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(refresh_raw, false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    assert_eq!(
        code(f.control.oidc_userinfo(access_raw).await.unwrap_err()),
        "invalid_token"
    );
    // Revoking an access token leaves its refresh token usable.
    let issued = issue(&f, false, true).await;
    let access_raw = leak(issued.access_token());
    f.control
        .revoke_oidc(revoke(access_raw, "graphit-cli"))
        .await
        .unwrap();
    assert_eq!(
        code(f.control.oidc_userinfo(access_raw).await.unwrap_err()),
        "invalid_token"
    );
    f.control
        .refresh_oidc(refresh(issued.refresh_token().unwrap(), false))
        .await
        .unwrap();
    let mut authenticated = revoke(access_raw, "graphit-cli");
    authenticated.authorization = Some(("graphit-cli", b"secret"));
    assert_eq!(
        code(f.control.revoke_oidc(authenticated).await.unwrap_err()),
        "invalid_client"
    );
    let mut missing = revoke(access_raw, "graphit-cli");
    missing.token = None;
    assert_eq!(
        code(f.control.revoke_oidc(missing).await.unwrap_err()),
        "invalid_request"
    );
    f.close().await;
}

async fn introspection_and_userinfo_read_live_grants(backend: Backend) {
    let f = Fixture::on(backend).await;
    let issued = f.code(false, true).await;
    let a = f
        .control
        .exchange_oidc_code(exchange(issued.code(), false))
        .await
        .unwrap();
    let b = issue(&f, false, false).await;
    f.exec("INSERT INTO roles(name,created_at) VALUES('editor',0)", &[])
        .await;
    f.exec(
        "INSERT INTO role_assignments(subject,role,created_at) VALUES('local|alice-subject','editor',0)",
        &[],
    )
    .await;
    let profile =
        serde_json::to_value(f.control.oidc_userinfo(a.access_token()).await.unwrap()).unwrap();
    assert_eq!(
        profile,
        json!({"sub":issued.oidc_subject(),"preferred_username":"alice","name":"Alice",
            "email":"alice@example.invalid","organization":"org","groups":["engineering"],
            "roles":["editor","user"]})
    );
    let json = |value| serde_json::to_value(value).unwrap();
    let other = json(
        f.control
            .introspect_oidc(a.access_token(), Some(b.access_token()))
            .await
            .unwrap(),
    );
    assert_eq!(other["active"], true);
    assert_eq!(other["client_id"], "graphit-cli");
    assert_eq!(other["scope"], "openid profile email");
    let own = json(
        f.control
            .introspect_oidc(a.access_token(), Some(a.access_token()))
            .await
            .unwrap(),
    );
    assert_eq!(own["scope"], "openid profile email offline_access");
    assert_eq!(
        json(
            f.control
                .introspect_oidc(a.access_token(), None)
                .await
                .unwrap()
        ),
        json!({"active":false})
    );
    assert_eq!(
        json(
            f.control
                .introspect_oidc(a.access_token(), Some("garbage"))
                .await
                .unwrap()
        ),
        json!({"active":false})
    );
    assert_eq!(
        code(
            f.control
                .introspect_oidc("garbage", None)
                .await
                .unwrap_err()
        ),
        "invalid_token"
    );
    f.exec(
        "UPDATE local_users SET enabled=0 WHERE username='alice'",
        &[],
    )
    .await;
    assert_eq!(
        code(f.control.oidc_userinfo(a.access_token()).await.unwrap_err()),
        "invalid_token"
    );
    f.close().await;
}

async fn end_session_revokes_the_subject_and_client(backend: Backend) {
    let f = Fixture::on(backend).await;
    let issued = issue(&f, false, true).await;
    let other = issue(&f, true, true).await;
    let hint = |raw, client| OidcEndSessionInput {
        id_token_hint: raw,
        client_id: client,
    };
    for (raw, client) in [
        (None, None),
        (Some("garbage"), None),
        (Some(issued.id_token()), Some(DYNAMIC)),
    ] {
        assert_eq!(
            code(
                f.control
                    .end_oidc_session(hint(raw, client))
                    .await
                    .unwrap_err()
            ),
            "invalid_request"
        );
    }
    f.control
        .end_oidc_session(hint(Some(issued.id_token()), Some("graphit-cli")))
        .await
        .unwrap();
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(issued.refresh_token().unwrap(), false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    assert_eq!(
        code(
            f.control
                .oidc_userinfo(issued.access_token())
                .await
                .unwrap_err()
        ),
        "invalid_token"
    );
    // The same user's grant at another client stays.
    f.control.oidc_userinfo(other.access_token()).await.unwrap();
    f.close().await;
}

async fn dynamic_registration_adds_public_clients(backend: Backend) {
    let f = Fixture::on(backend).await;
    let registered = f
        .control
        .register_oidc_client(
            br#"{"redirect_uris":["https://rp.example/cb"],"token_endpoint_auth_method":"none","client_name":"RP"}"#,
        )
        .await
        .unwrap();
    let registered = serde_json::to_value(registered).unwrap();
    assert_eq!(registered["client_name"], "RP");
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    let id = registered["client_id"].as_str().unwrap();
    let mut input = request(true, false);
    input.client_id = id;
    input.redirect_uri = "https://rp.example/cb";
    f.control.create_oidc_authorization(input).await.unwrap();
    assert_eq!(
        code(
            f.control
                .register_oidc_client(br#"{"redirect_uris":[]}"#)
                .await
                .unwrap_err()
        ),
        "invalid_client_metadata"
    );
    let disabled = f.control_with(
        Settings {
            authorization: authorization_with(false, 8192, 8192),
            ..Settings::default()
        },
        None,
    );
    assert!(!disabled.oidc_registration_enabled());
    assert_eq!(
        code(
            disabled
                .register_oidc_client(br#"{"redirect_uris":["https://rp.example/cb"]}"#)
                .await
                .unwrap_err()
        ),
        "not_found"
    );
    f.close().await;
}

async fn poll(f: &Fixture, device: &str) -> Result<broker_control::DeviceAccessToken, Error> {
    f.control.poll_device("graphit-cli", device).await
}
/// Signs alice in for `user_code` and records her consent challenge.
async fn consent(f: &Fixture, user_code: &str) -> broker_control::DeviceConsent {
    let normalized = normalize_device_user_code(user_code).unwrap();
    let login = broker_test_support::control::local_login_with(f.engine.clone(), false);
    let broker_control::LocalAuthStep::Complete(login) = login
        .password(
            &f.control,
            "alice",
            PASSWORD,
            None,
            LocalAuthBinding::DeviceApprove(normalized.as_bytes()),
        )
        .await
        .unwrap()
    else {
        panic!("no further stage is owed");
    };
    f.control
        .prepare_device_consent(user_code, login)
        .await
        .unwrap()
}
async fn device_grant_issues_after_consent(backend: Backend) {
    let f = Fixture::on(backend).await;
    assert_eq!(
        code(f.control.issue_device_code("other", "").await.unwrap_err()),
        "invalid_client"
    );
    assert_eq!(
        code(
            f.control
                .issue_device_code("graphit-cli", "openid")
                .await
                .unwrap_err()
        ),
        "invalid_scope"
    );
    let codes = f
        .control
        .issue_device_code("graphit-cli", "")
        .await
        .unwrap();
    assert!(codes.device_code().starts_with("gb_dc_"));
    assert_eq!(codes.interval_seconds(), 5);
    assert_eq!(
        code(poll(&f, codes.device_code()).await.unwrap_err()),
        "authorization_pending"
    );
    assert_eq!(
        code(poll(&f, codes.device_code()).await.unwrap_err()),
        "slow_down"
    );
    let approval = consent(&f, codes.user_code()).await;
    assert_eq!(approval.client_id(), "graphit-cli");
    assert_eq!(
        code(
            f.control
                .decide_device(codes.user_code(), "graphit-cli", "wrong", true)
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    f.control
        .decide_device(
            codes.user_code(),
            "graphit-cli",
            approval.secret().unwrap(),
            true,
        )
        .await
        .unwrap();
    f.exec("UPDATE oauth_device_codes SET last_poll_at=NULL", &[])
        .await;
    let token = poll(&f, codes.device_code()).await.unwrap();
    assert!((590..=600).contains(&token.expires_in().unwrap()));
    let access = claims(&f.issuer, token.access_token(), AUDIENCE);
    assert_eq!(access["client_id"], "graphit-cli");
    assert_eq!(access["preferred_username"], "alice");
    f.control.oidc_userinfo(token.access_token()).await.unwrap();
    assert_eq!(
        code(poll(&f, codes.device_code()).await.unwrap_err()),
        "invalid_grant"
    );
    let denied = f
        .control
        .issue_device_code("graphit-cli", "")
        .await
        .unwrap();
    let refusal = consent(&f, denied.user_code()).await;
    f.control
        .decide_device(
            denied.user_code(),
            "graphit-cli",
            refusal.secret().unwrap(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        code(poll(&f, denied.device_code()).await.unwrap_err()),
        "access_denied"
    );
    f.close().await;
}

async fn upstream_login(
    control: &broker_control::Control,
    op: &BrowserIssuer,
    verifier: &UpstreamBearerVerifier,
    request: &str,
) -> UpstreamLogin {
    let issued = control
        .begin_upstream_login(
            verifier,
            FlowContinuation::OAuth {
                provider_id: verifier.browser_options(end()).unwrap()[0].id.clone(),
                request_id: request.into(),
            },
            end(),
        )
        .await
        .unwrap();
    let code = op.authorize(&issued).await;
    control
        .complete_upstream_login(
            verifier,
            issued.state(),
            issued.browser_binding(),
            UpstreamLoginCallback::Code(&code),
            end(),
        )
        .await
        .unwrap()
}
async fn federated_logins_issue_and_refresh_while_trusted(backend: Backend) {
    let f = Fixture::on(backend).await;
    let mut op = BrowserIssuer::new().await;
    let mut fault = browser::Fault::default();
    fault
        .id_overrides
        .insert("mapped_subject".into(), json!("federated-subject"));
    fault.id_overrides.insert("roles".into(), json!(["editor"]));
    op.fault(fault);
    browser::register(&op, "public");
    let verifier = Arc::new(browser::verifier(
        &op,
        vec![browser::client("public")],
        Some("roles"),
    ));
    let trusted = f.control_with(Settings::default(), Some(verifier.clone()));
    let pending = trusted
        .create_oidc_authorization(request(false, true))
        .await
        .unwrap();
    let login = upstream_login(&trusted, &op, &verifier, pending.request()).await;
    let issued = trusted
        .complete_upstream_oidc_authorization(login)
        .await
        .unwrap();
    assert_eq!(issued.amr(), ["federated"]);
    let granted = trusted
        .exchange_oidc_code(exchange(issued.code(), false))
        .await
        .unwrap();
    let id = claims(&f.issuer, granted.id_token(), "graphit-cli");
    assert_eq!(id["amr"], json!(["federated"]));
    assert_eq!(id["roles"], json!(["editor", "user"]));
    let profile =
        serde_json::to_value(trusted.oidc_userinfo(granted.access_token()).await.unwrap()).unwrap();
    assert_eq!(profile["roles"], json!(["editor", "user"]));
    // A control that no longer trusts the issuer serves neither UserInfo nor refresh.
    assert_eq!(
        code(
            f.control
                .oidc_userinfo(granted.access_token())
                .await
                .unwrap_err()
        ),
        "invalid_token"
    );
    let raw = granted.refresh_token().unwrap();
    assert_eq!(
        code(
            f.control
                .refresh_oidc(refresh(raw, false))
                .await
                .unwrap_err()
        ),
        "invalid_grant"
    );
    // Without a local user row, concurrent refreshes serialise on the token row.
    let (a, b) = tokio::join!(
        trusted.refresh_oidc(refresh(raw, false)),
        trusted.refresh_oidc(refresh(raw, false))
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert_eq!(live_in_families(&f).await, 0);
    op.close().await;
    f.close().await;
}
