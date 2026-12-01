//! `Control::authenticate`: local opaque bearers read fresh from the database, and Broker JWTs.
use broker_control::{Accept, Principal};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, subject},
};
use serde_json::json;
use std::time::Duration;

backend_test!(
    local_bearers_follow_the_current_token_and_user,
    service_credentials_belong_to_service_users,
    broker_jwts_carry_their_signed_attributes,
    routes_accept_only_their_credential_kinds,
);

const HOUR: Duration = Duration::from_secs(3600);

async fn local_bearers_follow_the_current_token_and_user(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &[" dev ", "", "dev", "a,b"]).await;
    f.bearer(
        "gb_at_alice",
        "alice",
        LOCAL_AUDIENCE,
        &[" padded ", "presence:read"],
        HOUR,
    )
    .await;
    let Principal::Local(user) = f.local("gb_at_alice", &["presence:read"]).await.unwrap() else {
        panic!("a local bearer authenticates a local user");
    };
    assert_eq!(user.username(), "alice");
    assert_eq!(user.subject(), subject("alice"));
    assert_eq!(user.teams(), ["a,b", "dev"]);
    assert_eq!(user.scopes(), ["padded", "presence:read"]);
    assert_eq!(user.organization(), "org");
    // Required scopes match stored values exactly; trimming is only for the result.
    for required in ["padded", "presence:publish", "PRESENCE:READ"] {
        let error = f.local("gb_at_alice", &[required]).await.unwrap_err();
        assert_eq!(error.code, "unauthenticated", "{required}");
    }
    for raw in ["gb_at_unknown", "gb_at_", "GB_AT_alice", "gb_rt_alice"] {
        assert_eq!(f.local(raw, &[]).await.unwrap_err().code, "unauthenticated");
    }
    // Another audience, revocation, expiry, a disabled user and a stale revision all fail.
    f.bearer("gb_at_other", "alice", "other-api", &[], HOUR)
        .await;
    assert!(f.local("gb_at_other", &[]).await.is_err());
    f.bearer("gb_at_short", "alice", LOCAL_AUDIENCE, &[], Duration::ZERO)
        .await;
    assert!(f.local("gb_at_short", &[]).await.is_err());
    f.exec(
        "UPDATE local_tokens SET revoked_at=1 WHERE token_id='gb_at_alice'",
        &[],
    )
    .await;
    assert!(f.local("gb_at_alice", &[]).await.is_err());
    f.exec(
        "UPDATE local_tokens SET revoked_at=NULL WHERE token_id='gb_at_alice'",
        &[],
    )
    .await;
    f.local("gb_at_alice", &[]).await.unwrap();
    f.exec(
        "UPDATE local_users SET enabled=0 WHERE username='alice'",
        &[],
    )
    .await;
    assert!(f.local("gb_at_alice", &[]).await.is_err());
    f.exec(
        "UPDATE local_users SET enabled=1,revision=2 WHERE username='alice'",
        &[],
    )
    .await;
    assert!(f.local("gb_at_alice", &[]).await.is_err());
    // A malformed stored row is an outage, not a denial.
    f.exec(
        "UPDATE local_users SET revision=1,teams_json='{' WHERE username='alice'",
        &[],
    )
    .await;
    let error = f.local("gb_at_alice", &[]).await.unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("authentication_unavailable", 503)
    );
}

async fn service_credentials_belong_to_service_users(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("bot", "service", &[]).await;
    f.user("alice", "human", &[]).await;
    f.bearer("gb_sc_bot", "bot", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    f.bearer("gb_sc_alice", "alice", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    let Principal::Local(bot) = f.local("gb_sc_bot", &[]).await.unwrap() else {
        panic!("a service credential is local");
    };
    assert_eq!(bot.username(), "bot");
    assert!(f.local("gb_sc_alice", &[]).await.is_err());
}

async fn broker_jwts_carry_their_signed_attributes(backend: Backend) {
    let f = Fixture::new(backend).await;
    let raw = f.jwt(
        "broker-sub",
        &["task:read", "presence:read"],
        json!({"preferred_username":"alice","organization":"org","groups":["dev"]}),
    );
    let Principal::Native(claims) = f.native(&raw, &["task:read"]).await.unwrap() else {
        panic!("a JWT authenticates a native principal");
    };
    assert_eq!(claims.subject, "broker-sub");
    assert_eq!(claims.username.as_deref(), Some("alice"));
    assert_eq!(claims.teams, ["dev"]);
    let error = f.native(&raw, &["task:write"]).await.unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("insufficient_scope", 403)
    );
    let expired = f.jwt("broker-sub", &[], json!({"exp":1,"iat":0}));
    assert_eq!(
        f.native(&expired, &[]).await.unwrap_err().code,
        "unauthenticated"
    );
    assert_eq!(
        f.native("not.a.jwt", &[]).await.unwrap_err().code,
        "unauthenticated"
    );
}

async fn routes_accept_only_their_credential_kinds(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &[]).await;
    f.bearer("gb_at_alice", "alice", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    let jwt = f.jwt("broker-sub", &[], json!({}));
    let native_only = Accept {
        native: true,
        ..Accept::default()
    };
    assert!(f.control.authenticate(&jwt, &native_only).await.is_ok());
    assert!(
        f.control
            .authenticate("gb_at_alice", &native_only)
            .await
            .is_err()
    );
    assert!(f.local(&jwt, &[]).await.is_err());
    let both = Accept {
        native: true,
        local: Some(LOCAL_AUDIENCE.into()),
        upstream: false,
        scopes: vec![],
        indexing_job: false,
    };
    assert!(matches!(
        f.control.authenticate("gb_at_alice", &both).await.unwrap(),
        Principal::Local(_)
    ));
    assert!(matches!(
        f.control.authenticate(&jwt, &both).await.unwrap(),
        Principal::Native(_)
    ));
}
