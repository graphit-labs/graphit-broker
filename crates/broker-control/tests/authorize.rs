//! `Control::authorize` over the stored grants, recompiled only when the revision moves.
use broker_control::{
    Action, Capability, Error, ModelKind, Module, Policy, PresenceOp, Principal, StorageScope,
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{A, B, Fixture, rule},
};
use serde_json::json;

backend_test!(
    project_modules_need_an_exact_grant,
    presence_on_every_project_needs_an_unrestricted_rule,
    grants_are_read_on_every_call,
    invalid_policies_are_outages_not_denials,
    native_attributes_select_rules,
    hub_and_inference_use_literal_selectors,
);

async fn project(
    f: &Fixture,
    who: &Principal,
    module: Module,
    action: Action,
    project: &str,
) -> Result<std::sync::Arc<Policy>, Error> {
    f.control
        .authorize(who, Some(project), Capability::Project(module, action))
        .await
}
async fn allowed(f: &Fixture, who: &Principal, project: Option<&str>, c: Capability) -> bool {
    f.control.authorize(who, project, c).await.is_ok()
}

async fn project_modules_need_an_exact_grant(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &["dev"]).await;
    f.grants(&[
        rule("r", "user", "alice", &["task:read"], &[A]),
        rule("w", "team", "d?v", &["memory:write"], &[]),
        rule("h", "user", "alice", &["hub"], &[B]),
    ])
    .await;
    assert!(
        project(&f, &alice, Module::Task, Action::Read, A)
            .await
            .is_ok()
    );
    for (module, action, id) in [
        (Module::Task, Action::Write, A),
        (Module::Task, Action::Read, B),
        (Module::Hub, Action::Read, A),
        (Module::Knowledge, Action::Read, A),
    ] {
        let error = project(&f, &alice, module, action, id).await.unwrap_err();
        assert_eq!((error.code, error.status().as_u16()), ("forbidden", 403));
    }
    assert!(
        project(&f, &alice, Module::Memory, Action::Write, B)
            .await
            .is_ok()
    );
    assert!(
        project(&f, &alice, Module::Hub, Action::Read, B)
            .await
            .is_ok()
    );
    assert_eq!(
        project(&f, &alice, Module::Hub, Action::Write, B)
            .await
            .unwrap_err()
            .code,
        "invalid_operation"
    );
    for id in [
        "friendly",
        "01d39zy06fgsctvn4t2v9pkhfz",
        "00000000000000000000000000",
    ] {
        assert_eq!(
            project(&f, &alice, Module::Task, Action::Read, id)
                .await
                .unwrap_err()
                .code,
            "invalid_project"
        );
    }
    let policy = project(&f, &alice, Module::Task, Action::Read, A)
        .await
        .unwrap();
    assert!(policy.revision() > 1);
}

async fn presence_on_every_project_needs_an_unrestricted_rule(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let any = Capability::Presence(PresenceOp::Publish);
    for projects in [&[][..], &["*"][..]] {
        f.grants(&[rule("p", "user", "alice", &["presence:publish"], projects)])
            .await;
        assert!(allowed(&f, &alice, None, any.clone()).await);
    }
    f.grants(&[
        rule("a", "user", "alice", &["presence:publish"], &[A]),
        rule("b", "user", "alice", &["presence:read"], &[]),
    ])
    .await;
    assert!(!allowed(&f, &alice, None, any).await);
    assert!(
        f.control
            .authorize(&alice, Some(A), Capability::Presence(PresenceOp::Publish))
            .await
            .is_ok()
    );
    assert!(
        f.control
            .authorize(&alice, Some(B), Capability::Presence(PresenceOp::Read))
            .await
            .is_ok()
    );
}

async fn grants_are_read_on_every_call(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    let read = Capability::Project(Module::Ast, Action::Read);
    f.grants(&[rule("a", "authenticated", "", &["ast:*"], &[A])])
        .await;
    let first = f
        .control
        .authorize(&alice, Some(A), read.clone())
        .await
        .unwrap();
    let again = f
        .control
        .authorize(&alice, Some(A), read.clone())
        .await
        .unwrap();
    assert!(
        std::sync::Arc::ptr_eq(&first, &again),
        "an unchanged revision reuses the compiled policy"
    );
    f.grants(&[]).await;
    assert_eq!(
        f.control
            .authorize(&alice, Some(A), read)
            .await
            .unwrap_err()
            .code,
        "forbidden"
    );
}

async fn invalid_policies_are_outages_not_denials(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &[]).await;
    f.grants(&[
        rule("a", "user", "alice", &["task:read"], &[A]),
        rule("z", "team", "[", &["memory:read"], &[B]),
    ])
    .await;
    let error = f
        .control
        .authorize(
            &alice,
            Some(A),
            Capability::Project(Module::Task, Action::Read),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (error.code, error.status().as_u16()),
        ("invalid_policy", 503)
    );
    // The literal Hub family compiles on its own and keeps working.
    f.grants(&[
        rule("h", "user", "alice", &["hub"], &[]),
        rule("z", "team", "[", &["memory:read"], &[B]),
    ])
    .await;
    assert!(
        f.control
            .authorize(&alice, None, Capability::Hub)
            .await
            .is_ok()
    );
}

async fn native_attributes_select_rules(backend: Backend) {
    let f = Fixture::new(backend).await;
    let raw = f.jwt(
        "broker-sub",
        &[],
        json!({"preferred_username":"alice","organization":"org","groups":["dev"]}),
    );
    let principal = f.native(&raw, &[]).await.unwrap();
    for (access, who, allowed) in [
        ("subject", "broker-sub", true),
        ("subject", "https://broker.test|broker-*", true),
        ("user", "Alice", false),
        ("team", "de?", true),
        ("organization", "org", true),
        ("anonymous", "", false),
    ] {
        f.grants(&[rule("a", access, who, &["task:read"], &[A])])
            .await;
        assert_eq!(
            f.control
                .authorize(
                    &principal,
                    Some(A),
                    Capability::Project(Module::Task, Action::Read)
                )
                .await
                .is_ok(),
            allowed,
            "{access}/{who}"
        );
    }
}

async fn hub_and_inference_use_literal_selectors(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &["dev"]).await;
    f.grants(&[
        rule("a", "user", "ali*", &["hub", "rerank"], &[]),
        rule("b", "team", "dev", &["embeddings"], &[]),
    ])
    .await;
    assert!(
        !allowed(&f, &alice, None, Capability::Hub).await,
        "Hub principals are literal"
    );
    assert!(!allowed(&f, &alice, None, Capability::Inference(ModelKind::Rerank)).await);
    assert!(
        allowed(
            &f,
            &alice,
            None,
            Capability::Inference(ModelKind::Embeddings)
        )
        .await
    );
    assert!(
        !allowed(
            &f,
            &alice,
            Some(A),
            Capability::Storage(StorageScope::project(A, Module::Task).unwrap())
        )
        .await
    );
}
