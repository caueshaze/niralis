use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use niralis_discovery::LaunchMode;
use niralis_protocol::NiralisResponse;
use niralis_session::{StartedSession, WorkerSessionLauncher};
use zeroize::Zeroizing;

use super::profile_support::{
    binding, binding_from, context, setup_profile_fixture, test_authority,
};
use super::support::{
    login_request, CountingAuthenticator, CountingSessionLauncher, StubUserDirectory,
};
use crate::config::Config;
use crate::handler::transactions::{self, TransactionTable};
use crate::handler::{DaemonHandler, RequestHandler};
use crate::login_backend::{
    LocalLoginBackend, LoginAttempt, LoginBackend, LoginBackendError, PamWorkerLoginBackend,
};

#[test]
fn trusted_profile_requires_consumed_binding_and_independent_seat_generation() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(1);
    let ctx = context(&fx.public_id);
    transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let consumed =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();

    let wrong_gen_attempt = LoginAttempt {
        cancel: None,
        username: "test".into(),
        password: Zeroizing::new("pw".into()),
        session: fx.catalog.entries()[0].session.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None,
        prepared_launch: Some(fx.prepared.clone()),
        consumed_binding: Some(consumed),
        attempt_id: ctx.attempt_id,
        seat_generation: Some(99),
        connection: Some(req.clone()),
        conversation: None,
    };
    assert_eq!(
        wrong_gen_attempt.contract_exec_plan().unwrap_err(),
        LoginBackendError::InfrastructureFailed
    );
    transactions::finish(&table, &req, false);

    let worker_dir = tempfile::tempdir().unwrap();
    let worker_marker = worker_dir.path().join("worker-called");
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
        attempt_id: ctx.attempt_id,
        seat_generation: Some(3),
        connection: Some(req),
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
fn post_consume_stale_catalog_or_cancel_blocks_backend_delivery_and_launcher() {
    for action in ["reload", "replace", "revoke", "cancel"] {
        let fx = setup_profile_fixture();
        let req = binding(1);
        let ctx = context(&fx.public_id);
        let table = TransactionTable::new();
        transactions::begin(&table, &req).unwrap();
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
        let consumed =
            transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();

        match action {
            "reload" => {
                let _ = fx.catalog.reload(&fx.config).unwrap();
            }
            "replace" => {
                let _ = fx.catalog.replace_authority(&fx.config).unwrap();
            }
            "revoke" => fx.catalog.revoke_authority().unwrap(),
            _ => {
                transactions::finish(&table, &req, false);
            }
        }

        let auth = CountingAuthenticator::always_fails();
        let auth_calls = auth.calls.clone();
        let launcher = CountingSessionLauncher::default();
        let launch_calls = launcher.calls.clone();
        let local_backend = LocalLoginBackend::new(auth, launcher);

        let attempt = LoginAttempt {
            cancel: None,
            username: "test".into(),
            password: Zeroizing::new("pw".into()),
            session: fx.catalog.entries()[0].session.clone(),
            launch_mode: LaunchMode::TrustedProfile,
            launch_spec: None,
            prepared_launch: Some(fx.prepared),
            consumed_binding: Some(consumed),
            attempt_id: ctx.attempt_id,
            seat_generation: ctx.seat_generation,
            connection: Some(req),
            conversation: None,
        };
        assert_eq!(
            local_backend.login(attempt).unwrap_err(),
            LoginBackendError::InfrastructureFailed,
            "action {action}"
        );
        assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
        assert_eq!(launch_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn in_flight_backend_cancellation_prevents_late_transaction_commit_resurrection() {
    struct BarrierOkBackend {
        entered_tx: mpsc::SyncSender<()>,
        proceed_rx: std::sync::Mutex<mpsc::Receiver<()>>,
        session: niralis_protocol::SessionInfo,
    }
    impl LoginBackend for BarrierOkBackend {
        fn login(&self, attempt: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
            self.entered_tx.send(()).unwrap();
            self.proceed_rx.lock().unwrap().recv().unwrap();
            Ok(StartedSession {
                username: attempt.username,
                session: self.session.clone(),
            })
        }
    }

    for disconnect in [false, true] {
        let fx = setup_profile_fixture();
        let session = fx.catalog.entries()[0].session.clone();
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (proceed_tx, proceed_rx) = mpsc::sync_channel(0);
        let handler = DaemonHandler::new(
            Config::default(),
            BarrierOkBackend {
                entered_tx,
                proceed_rx: std::sync::Mutex::new(proceed_rx),
                session,
            },
            StubUserDirectory::default(),
            fx.catalog,
        );
        let authority = test_authority();
        let req = binding_from(&authority);

        std::thread::scope(|scope| {
            let handler_ref = &handler;
            let auth_ref = &authority;
            let canceller = scope.spawn(move || {
                entered_rx.recv().unwrap();
                if disconnect {
                    handler_ref.connection_closed(auth_ref);
                } else {
                    let _ = handler_ref.cancel_authenticated(auth_ref, 2, 1);
                }
                proceed_tx.send(()).unwrap();
            });
            let NiralisResponse::Error { message } =
                handler.handle_authenticated(&authority, 1, login_request("pw", &fx.public_id))
            else {
                panic!("late Ok after cancellation must not commit");
            };
            assert_eq!(message, "login completion unavailable");
            let duplicate = handler.cancel_authenticated(&authority, 2, 1);
            assert!(matches!(duplicate, NiralisResponse::Error { .. }));
            canceller.join().unwrap();
        });
        assert!(handler
            .transactions
            .lock()
            .unwrap()
            .get(&transactions::key(&req))
            .is_none());
    }
}

#[test]
fn duplicate_request_id_at_handler_is_rejected_without_overwriting_transaction() {
    let fx = setup_profile_fixture();
    let backend =
        super::support::CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
    let backend_calls = backend.calls.clone();
    let handler = DaemonHandler::new(
        Config::default(),
        backend,
        StubUserDirectory::default(),
        fx.catalog,
    );
    let authority = test_authority();
    let binding = binding_from(&authority);
    super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    let NiralisResponse::Error { message } =
        handler.handle_authenticated(&authority, 1, login_request("pw", &fx.public_id))
    else {
        panic!("expected duplicate request rejection");
    };
    assert_eq!(message, "duplicate login request");
    assert_eq!(backend_calls.load(Ordering::SeqCst), 0);
    super::super::transactions::finish(&handler.transactions, &binding, false);
}
