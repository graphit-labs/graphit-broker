//! Local sign-in over `Control`: password, lockout, password change, TOTP and recovery codes.
use broker_control::{LocalAuthStage, LocalAuthStep, LoginError, PendingLocalAuth, db::Sql};
use broker_security::{LocalAuthBinding, LocalAuthPurpose};
use broker_test_support::{
    backend::{Backend, deadline},
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, PASSWORD, local_login, subject},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

backend_test!(
    passwords_sign_in_and_failures_lock_the_username,
    a_required_password_change_comes_first_and_revokes_tokens,
    totp_enrolment_codes_and_recovery_complete_the_login,
    challenges_are_bound_to_their_browser_flow,
    a_stage_locks_the_user_before_its_challenge,
);

const NEW_PASSWORD: &str = "another sufficiently long password";
const ADMIN: LocalAuthBinding<'static> = LocalAuthBinding::AdminLogin;

fn pending(step: LocalAuthStep) -> PendingLocalAuth {
    match step {
        LocalAuthStep::Pending(pending) => pending,
        LocalAuthStep::Complete(_) => panic!("a stage is still owed"),
    }
}
fn totp(secret_uri: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    totp_rs::Totp::from_url(secret_uri)
        .unwrap()
        .generate(now)
        .to_string()
}

async fn passwords_sign_in_and_failures_lock_the_username(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", false).await;
    let login = local_login(false).await;
    let LocalAuthStep::Complete(done) = login
        .password(&f.control, " alice ", PASSWORD, None, ADMIN)
        .await
        .unwrap()
    else {
        panic!("no stage is owed");
    };
    assert_eq!((done.username(), done.revision()), ("alice", 1));
    assert_eq!(done.auth_method(), "local-password");
    assert!(matches!(done.purpose(), LocalAuthPurpose::AdminLogin));
    for (username, password) in [
        ("alice", "wrong password"),
        ("nobody", PASSWORD),
        ("", PASSWORD),
    ] {
        assert!(matches!(
            login
                .password(&f.control, username, password, None, ADMIN)
                .await,
            Err(LoginError::Denied)
        ));
    }
    // A second failure locks alice, even with the right password; others still sign in.
    assert!(matches!(
        login
            .password(&f.control, "alice", "wrong again", None, ADMIN)
            .await,
        Err(LoginError::Denied)
    ));
    assert!(matches!(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await,
        Err(LoginError::RateLimited(_))
    ));
    f.human("bob", false).await;
    login
        .password(&f.control, "bob", PASSWORD, None, ADMIN)
        .await
        .unwrap();
    // Disabled users and service identities cannot sign in.
    f.exec("UPDATE local_users SET enabled=0 WHERE username='bob'", &[])
        .await;
    assert!(matches!(
        login
            .password(&f.control, "bob", PASSWORD, None, ADMIN)
            .await,
        Err(LoginError::Denied)
    ));
    assert!(
        login
            .next_password_challenge(LocalAuthPurpose::AdminLogin)
            .unwrap()
            .is_none()
    );
}

async fn a_required_password_change_comes_first_and_revokes_tokens(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", true).await;
    f.bearer(
        "gb_at_alice",
        "alice",
        LOCAL_AUDIENCE,
        &[],
        Duration::from_secs(600),
    )
    .await;
    let login = local_login(false).await;
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await
            .unwrap(),
    );
    assert_eq!(step.stage(), LocalAuthStage::PasswordChange);
    let challenge = step.challenge().to_owned();
    assert_eq!(
        login
            .load(&f.control, &challenge, ADMIN)
            .await
            .unwrap()
            .stage(),
        LocalAuthStage::PasswordChange
    );
    // The new password must follow the policy and differ from the old one.
    for password in ["short", PASSWORD] {
        assert!(matches!(
            login
                .change_password(&f.control, &challenge, ADMIN, password)
                .await,
            Err(LoginError::InvalidPassword)
        ));
    }
    assert!(matches!(
        login.mfa(&f.control, &challenge, ADMIN, "123456").await,
        Err(LoginError::Denied)
    ));
    let LocalAuthStep::Complete(done) = login
        .change_password(&f.control, &challenge, ADMIN, NEW_PASSWORD)
        .await
        .unwrap()
    else {
        panic!("no MFA is required");
    };
    assert_eq!(done.revision(), 2);
    // The challenge is spent and the user's tokens are revoked.
    assert!(matches!(
        login
            .change_password(&f.control, &challenge, ADMIN, NEW_PASSWORD)
            .await,
        Err(LoginError::Denied)
    ));
    assert!(f.local("gb_at_alice", &[]).await.is_err());
    login
        .password(&f.control, "alice", NEW_PASSWORD, None, ADMIN)
        .await
        .unwrap();
}

async fn totp_enrolment_codes_and_recovery_complete_the_login(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", false).await;
    let login = local_login(true).await;
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await
            .unwrap(),
    );
    assert_eq!(step.stage(), LocalAuthStage::Enrollment);
    let uri = step.enrollment().unwrap().otpauth_uri().to_owned();
    let challenge = step.challenge().to_owned();
    // A reload shows the same secret; a wrong code keeps the stage pending.
    let reloaded = login.load(&f.control, &challenge, ADMIN).await.unwrap();
    assert_eq!(reloaded.enrollment().unwrap().otpauth_uri(), uri);
    let retry = pending(
        login
            .mfa(&f.control, &challenge, ADMIN, "000000")
            .await
            .unwrap(),
    );
    assert_eq!(retry.stage(), LocalAuthStage::Enrollment);
    let code = totp(&uri);
    let LocalAuthStep::Complete(mut done) = login
        .mfa(&f.control, &challenge, ADMIN, &code)
        .await
        .unwrap()
    else {
        panic!("the enrolment completes the login");
    };
    assert_eq!(done.auth_method(), "local-password+totp");
    let codes: Vec<String> = done
        .take_recovery_codes()
        .unwrap()
        .iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(codes.len(), 10);
    assert!(done.take_recovery_codes().is_none());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM local_mfa_recovery_codes WHERE subject=$1",
            &[subject("alice").into()]
        )
        .await,
        10.into()
    );

    // The next login asks for a code; the code just used cannot be replayed.
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await
            .unwrap(),
    );
    assert_eq!(step.stage(), LocalAuthStage::Mfa);
    assert!(step.enrollment().is_none());
    let replayed = login
        .mfa(&f.control, step.challenge(), ADMIN, &code)
        .await
        .unwrap();
    assert!(matches!(replayed, LocalAuthStep::Pending(_)));
    // A recovery code completes the login once.
    let LocalAuthStep::Complete(done) = login
        .mfa(&f.control, step.challenge(), ADMIN, &codes[0])
        .await
        .unwrap()
    else {
        panic!("a recovery code completes the login");
    };
    assert_eq!(done.auth_method(), "local-password+totp");
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await
            .unwrap(),
    );
    assert!(matches!(
        login
            .mfa(&f.control, step.challenge(), ADMIN, &codes[0])
            .await
            .unwrap(),
        LocalAuthStep::Pending(_)
    ));
}

async fn challenges_are_bound_to_their_browser_flow(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", true).await;
    let login = local_login(false).await;
    let flow = LocalAuthBinding::OauthAuthorize(b"request-one");
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, flow)
            .await
            .unwrap(),
    );
    let challenge = step.challenge().to_owned();
    for other in [
        LocalAuthBinding::OauthAuthorize(b"request-two"),
        LocalAuthBinding::DeviceApprove(b"request-one"),
        ADMIN,
    ] {
        assert!(matches!(
            login.load(&f.control, &challenge, other).await,
            Err(LoginError::Denied)
        ));
    }
    for raw in ["", "not-a-challenge"] {
        assert!(matches!(
            login.load(&f.control, raw, flow).await,
            Err(LoginError::Denied)
        ));
    }
    login.load(&f.control, &challenge, flow).await.unwrap();
    // An expired challenge is refused; a changed user invalidates it.
    f.exec(
        "UPDATE local_auth_challenges SET expires_at=created_at+1",
        &[],
    )
    .await;
    assert!(matches!(
        login.load(&f.control, &challenge, flow).await,
        Err(LoginError::Denied)
    ));
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, flow)
            .await
            .unwrap(),
    );
    f.exec("UPDATE local_users SET revision=5", &[]).await;
    assert!(matches!(
        login.load(&f.control, step.challenge(), flow).await,
        Err(LoginError::Denied)
    ));
}

/// A stage locks the user before its challenge, the order of the local invalidators
/// (password sign-in, user edits), so the two never deadlock.
async fn a_stage_locks_the_user_before_its_challenge(backend: Backend) {
    static LOCK_USER: Sql =
        Sql::new("SELECT revision FROM local_users WHERE subject=$1 FOR UPDATE");
    static LOCK_CHALLENGES: Sql =
        Sql::new("SELECT challenge_hash FROM local_auth_challenges WHERE subject=$1 FOR UPDATE");
    let f = Fixture::new(backend).await;
    f.human("alice", false).await;
    let login = local_login(true).await;
    let step = pending(
        login
            .password(&f.control, "alice", PASSWORD, None, ADMIN)
            .await
            .unwrap(),
    );
    let challenge = step.challenge().to_owned();
    let alice = subject("alice");
    // An invalidator holds the user ...
    let mut invalidator = f.db.write(deadline()).await.unwrap();
    invalidator
        .one(&LOCK_USER, &[alice.as_str().into()])
        .await
        .unwrap();
    // ... while a stage starts and waits for it ...
    let stage = tokio::spawn({
        let (login, control) = (login.clone(), f.control.clone());
        async move { login.mfa(&control, &challenge, ADMIN, "000000").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // ... so the invalidator still takes the challenge and commits.
    invalidator
        .all(&LOCK_CHALLENGES, &[alice.as_str().into()])
        .await
        .unwrap();
    invalidator.commit().await.unwrap();
    let step = pending(stage.await.unwrap().unwrap());
    assert_eq!(step.stage(), LocalAuthStage::Enrollment);
}
