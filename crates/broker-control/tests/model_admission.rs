//! Embeddings and rerank admission: the model grant decides, for any credential kind.
use broker_control::ModelKind;
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, rule},
};
use std::time::{Duration, Instant};

backend_test!(model_grants_admit_callers_per_kind);

async fn model_grants_admit_callers_per_kind(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &[]).await;
    f.bearer(
        "gb_at_alice",
        "alice",
        LOCAL_AUDIENCE,
        &["models"],
        Duration::from_secs(600),
    )
    .await;
    let admit = async |kind, bearer: Option<&str>| {
        f.control
            .admit_model(
                kind,
                bearer,
                LOCAL_AUDIENCE,
                &["models".to_owned()],
                Instant::now() + Duration::from_secs(30),
            )
            .await
    };
    // No grant: everyone is refused.
    assert_eq!(
        admit(ModelKind::Rerank, Some("gb_at_alice"))
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
    // An authenticated embeddings grant admits alice for embeddings only.
    f.grants(&[rule("e", "authenticated", "", &["embeddings"], &[])])
        .await;
    let admitted = admit(ModelKind::Embeddings, Some("gb_at_alice"))
        .await
        .unwrap();
    admitted.check().unwrap();
    assert!(admitted.deadline() <= Instant::now() + Duration::from_secs(30));
    assert!(admit(ModelKind::Rerank, Some("gb_at_alice")).await.is_err());
    assert!(admit(ModelKind::Embeddings, None).await.is_err());
    // Bad credentials are unauthenticated, not merely forbidden.
    assert_eq!(
        admit(ModelKind::Embeddings, Some("gb_at_nobody"))
            .await
            .unwrap_err()
            .code,
        "unauthenticated"
    );
    // An anonymous grant admits callers without a credential.
    f.grants(&[rule("r", "anonymous", "", &["rerank"], &[])])
        .await;
    let anonymous = admit(ModelKind::Rerank, None).await.unwrap();
    anonymous.check().unwrap();
    assert!(admit(ModelKind::Embeddings, None).await.is_err());
}
