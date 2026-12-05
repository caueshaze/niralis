use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use niralis_auth::MockAuthenticator;
use niralis_discovery::{LaunchMode, LaunchModeSelector, ResolvedSessionLaunchSpec};
use niralis_protocol::NiralisResponse;
use niralis_session::{
    MockSessionLauncher, SessionExecPlanMode, SessionPlanDigestAlgorithm, WorkerSessionLauncher,
};
use zeroize::Zeroizing;

use super::profile_support::{
    binding, binding_from, context, setup_profile_fixture, test_authority,
};
use super::support::{
    login_request, CountingAuthenticator, CountingSessionLauncher, StubUserDirectory,
};
use crate::config::Config;
use crate::handler::login::{handle_login_with_mode_and_binding, session_unavailable};
use crate::handler::transactions::{self, TransactionTable};
use crate::handler::{DaemonHandler, RequestHandler};
use crate::login_backend::{
    LocalLoginBackend, LoginAttempt, LoginBackend, LoginBackendError, PamWorkerLoginBackend,
};

#[test]
fn handler_local_and_pam_worker_backends_reject_trusted_profile_without_calling_launcher() {
    let fx = setup_profile_fixture();
    let auth = CountingAuthenticator::always_fails();
    let auth_calls = auth.calls.clone();
    let launcher = CountingSessionLauncher::default();
    let launch_calls = launcher.calls.clone();
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(auth, launcher),
        StubUserDirectory::default(),
        fx.catalog.clone(),
    );
    let authority = test_authority();
    let binding = binding_from(&authority);
    super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    let resp = handle_login_with_mode_and_binding(
        &handler,
        "test".into(),
        "pw".into(),
        fx.public_id.clone(),
        LaunchModeSelector::TrustedProfile {
            profile_id: "niri-direct".into(),
        },
        Some(binding.clone()),
        None,
    );
    super::super::transactions::finish(&handler.transactions, &binding, false);
    assert_eq!(resp, session_unavailable());
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    assert_eq!(launch_calls.load(Ordering::SeqCst), 0);

    let auth2 = CountingAuthenticator::always_fails();
    let auth2_calls = auth2.calls.clone();
    let launcher2 = CountingSessionLauncher::default();
    let launch2_calls = launcher2.calls.clone();
    let local_backend = LocalLoginBackend::new(auth2, launcher2);
    let attempt = LoginAttempt {
        cancel: None,
        username: "test".into(),
        password: Zeroizing::new("pw".into()),
        session: fx.catalog.entries()[0].session.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None,
        prepared_launch: Some(fx.prepared.clone()),
        consumed_binding: None,
        attempt_id: 77,
        seat_generation: Some(1),
        connection: Some(binding.clone()),
        conversation: None,
    };
    assert_eq!(
        local_backend.login(attempt).unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
    assert_eq!(auth2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(launch2_calls.load(Ordering::SeqCst), 0);

    let worker_dir = tempfile::tempdir().unwrap();
    let worker_marker = worker_dir.path().join("worker-invoked");
    let worker_script = worker_dir.path().join("worker");
    std::fs::write(
        &worker_script,
        format!("#!/bin/sh\n: > '{}'\n", worker_marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&worker_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let worker_launcher = WorkerSessionLauncher::new(
        worker_script,
        PathBuf::from("/nonexistent/child"),
        PathBuf::from("/nonexistent/probe"),
        Duration::from_millis(50),
        Vec::new(),
    )
    .unwrap();
    let pam_backend = PamWorkerLoginBackend::new(worker_launcher, "niralis".into());
    let attempt_pam = LoginAttempt {
        cancel: None,
        username: "test".into(),
        password: Zeroizing::new("pw".into()),
        session: fx.catalog.entries()[0].session.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None,
        prepared_launch: Some(fx.prepared),
        consumed_binding: None,
        attempt_id: 78,
        seat_generation: Some(1),
        connection: Some(binding),
        conversation: None,
    };
    assert_eq!(
        pam_backend.login(attempt_pam).unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
    assert!(!worker_marker.exists());
    pam_backend.shutdown_sessions();
}

#[test]
fn absent_profile_and_unbound_profile_never_fallback_and_traditional_login_still_succeeds() {
    let fx = setup_profile_fixture();
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(MockAuthenticator, MockSessionLauncher),
        StubUserDirectory::default(),
        fx.catalog,
    );
    let authority = test_authority();
    let binding = binding_from(&authority);

    super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "test".into(),
            fx.public_id.clone(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "missing-profile".into(),
            },
            Some(binding.clone()),
            None,
        ),
        session_unavailable()
    );
    super::super::transactions::finish(&handler.transactions, &binding, false);

    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "test".into(),
            fx.public_id.clone(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "niri-direct".into(),
            },
            None,
            None,
        ),
        session_unavailable()
    );

    assert!(matches!(
        handler.handle_authenticated(&authority, 9, login_request("test", &fx.public_id)),
        NiralisResponse::LoginOk { .. }
    ));
}

#[test]
fn contract_exec_plan_preserves_profile_data_and_never_falls_back_to_launch_spec() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(1);
    let ctx = context(&fx.public_id);
    transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let consumed =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();

    let attempt = LoginAttempt {
        cancel: None,
        username: "test".into(),
        password: Zeroizing::new("pw".into()),
        session: fx.catalog.entries()[0].session.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None,
        prepared_launch: Some(fx.prepared.clone()),
        consumed_binding: Some(consumed),
        attempt_id: ctx.attempt_id,
        seat_generation: ctx.seat_generation,
        connection: Some(req.clone()),
        conversation: None,
    };
    // A missing capability must fail before the single-use binding is consumed.
    assert_eq!(
        attempt.exec_plan().unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
    let contract_plan = attempt.contract_exec_plan().unwrap();
    assert_eq!(contract_plan.mode, SessionExecPlanMode::TrustedProfile);
    let profile = contract_plan.trusted_profile.as_deref().unwrap();
    assert_eq!(profile.digest_algorithm, SessionPlanDigestAlgorithm::Sha256);
    assert_eq!(profile.authority_id, fx.catalog.authority_id().as_u128());
    assert_eq!(profile.catalog_generation, fx.catalog.generation().as_u64());
    assert_eq!(profile.profile_id, "niri-direct");
    assert_eq!(profile.pre_admission_seat_generation, 3);
    assert_eq!(profile.argv[1], b"arg with spaces");
    // Second extraction from the same single-use token is rejected.
    assert_eq!(
        attempt.contract_exec_plan().unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
    assert_eq!(
        attempt.exec_plan().unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );

    let missing_prepared = LoginAttempt {
        cancel: None,
        username: "test".into(),
        password: Zeroizing::new("pw".into()),
        session: fx.catalog.entries()[0].session.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: Some(ResolvedSessionLaunchSpec {
            session: fx.catalog.entries()[0].session.clone(),
            source_path: fx.prepared.desktop_entry().to_path_buf(),
            executable: fx.prepared.desktop_entry().to_path_buf(),
            argv: vec![fx.prepared.desktop_entry().as_os_str().into()],
        }),
        prepared_launch: None,
        consumed_binding: None,
        attempt_id: 1,
        seat_generation: Some(1),
        connection: Some(req),
        conversation: None,
    };
    assert_eq!(
        missing_prepared.contract_exec_plan().unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
}
include!("profile_backend_bound.rs");
