use super::profile_support::{binding_from, test_authority};
use super::support::{
    login_request, StubSessionDirectory, StubUserDirectory, TrackingAuthenticator,
};
use crate::config::Config;
use crate::handler::{transactions, DaemonHandler, RequestHandler};
use crate::login_backend::{LocalLoginBackend, LoginAttempt, LoginBackend, PamWorkerLoginBackend};
use niralis_auth::{AuthError, AuthenticatedTransaction, Authenticator, MockAuthenticator};
use niralis_protocol::NiralisResponse;
use niralis_session::{
    AttemptCancelPhase, CancellationRequest, MockSessionLauncher, WorkerSessionLauncher,
};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

struct BlockingAuth {
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}
impl Authenticator for BlockingAuth {
    fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Box<dyn AuthenticatedTransaction>, AuthError> {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        MockAuthenticator.authenticate(username, password)
    }
}

#[test]
fn local_backend_cancel_during_auth_keeps_owner_until_operation_returns() {
    let (entered, rx) = mpsc::sync_channel(0);
    let (release, release_rx) = mpsc::sync_channel(0);
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(
            BlockingAuth {
                entered,
                release: Mutex::new(release_rx),
            },
            MockSessionLauncher,
        ),
        StubUserDirectory::default(),
        StubSessionDirectory::default(),
    );
    let authority = test_authority();
    let binding = binding_from(&authority);
    std::thread::scope(|scope| {
        let task = scope
            .spawn(|| handler.handle_authenticated(&authority, 1, login_request("test", "niri")));
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let state = transactions::attempt(&handler.transactions, &binding).unwrap();
        let mut wrong = binding.clone();
        wrong.connection_epoch += 1;
        assert!(!handler.login_backend.cancel_login(&wrong));
        assert!(handler.login_backend.cancel_login(&binding));
        assert_eq!(state.phase(), AttemptCancelPhase::CancelAccepted);
        assert_eq!(
            handler.cancel_authenticated(&authority, 2, 1),
            NiralisResponse::Error {
                message: "login cancellation accepted".into()
            }
        );
        assert!(transactions::attempt(&handler.transactions, &binding).is_some());
        release.send(()).unwrap();
        assert!(!matches!(
            task.join().unwrap(),
            NiralisResponse::LoginOk { .. }
        ));
        assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert!(transactions::attempt(&handler.transactions, &binding).is_none());
        assert!(!handler.login_backend.cancel_login(&binding));
    });
}

#[test]
fn pre_backend_traditional_cancel_has_zero_authentication_and_no_resurrection() {
    let auth = TrackingAuthenticator::succeeds();
    let calls = auth.calls.clone();
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(auth, MockSessionLauncher),
        StubUserDirectory::default(),
        StubSessionDirectory::default(),
    );
    let authority = test_authority();
    let binding = binding_from(&authority);
    let state = transactions::begin(&handler.transactions, &binding).unwrap();
    handler.connection_closed(&authority);
    assert_eq!(state.phase(), AttemptCancelPhase::CancelAccepted);
    let result = super::super::login::handle_login_with_binding(
        &handler,
        "test".into(),
        "test".into(),
        "niri".into(),
        Some(binding.clone()),
        None,
    );
    assert!(!matches!(result, NiralisResponse::LoginOk { .. }));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(!transactions::finish_attempt(
        &handler.transactions,
        &binding,
        &state,
        false
    ));
    let next = transactions::begin(&handler.transactions, &binding).unwrap();
    assert_ne!(state.identity(), next.identity());
    assert!(!transactions::finish_attempt(
        &handler.transactions,
        &binding,
        &state,
        false
    ));
    assert_eq!(
        transactions::attempt(&handler.transactions, &binding)
            .unwrap()
            .identity(),
        next.identity()
    );
    assert_eq!(
        next.handle().request_cancel(),
        CancellationRequest::Accepted
    );
}

fn attempt(
    cancel: niralis_session::AttemptCancelState,
    binding: niralis_session::LoginRequestBinding,
) -> LoginAttempt {
    LoginAttempt {
        cancel: Some(cancel.clone()),
        username: "test".into(),
        password: zeroize::Zeroizing::new("test".into()),
        session: super::support::niri_session(),
        launch_mode: niralis_discovery::LaunchMode::Traditional,
        launch_spec: None,
        prepared_launch: None,
        consumed_binding: None,
        attempt_id: cancel.identity().attempt_id,
        seat_generation: Some(0),
        connection: Some(binding),
        conversation: None,
    }
}
#[test]
fn both_backends_reject_precancel_and_identity_mismatch_before_plan_auth_or_spawn() {
    let local = LocalLoginBackend::new(MockAuthenticator, MockSessionLauncher);
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("worker-created");
    let worker = WorkerSessionLauncher::new(
        marker.clone(),
        "/unused-child".into(),
        "/unused-probe".into(),
        Duration::from_secs(1),
        vec![],
    )
    .unwrap();
    let pam = PamWorkerLoginBackend::new(worker, "niralis".into());
    for backend in [&local as &dyn LoginBackend, &pam as &dyn LoginBackend] {
        for mismatched in [false, true] {
            let binding = binding_from(&test_authority());
            let (state, handle) = niralis_session::AttemptCancelState::new(
                niralis_session::AttemptCancelIdentity::new(1, 400).unwrap(),
            );
            let mut request = attempt(state.clone(), binding.clone());
            if mismatched {
                request.attempt_id += 1;
            } else {
                handle.request_cancel();
            }
            assert!(backend.login(request).is_err());
            assert!(!backend.cancel_login(&binding));
        }
    }
    assert!(!marker.exists());
}

#[test]
fn reload_after_exec_plan_extraction_preserves_traditional_admission_and_commit() {
    struct ReloadLauncher {
        catalog: niralis_discovery::SessionCatalog,
        config: niralis_discovery::SessionDiscoveryConfig,
    }
    impl niralis_session::SessionLauncher for ReloadLauncher {
        fn begin_login(
            &self,
            _: niralis_session::UnauthenticatedLoginRequest,
            _: niralis_session::LoginSecret,
            _: &dyn niralis_session::LoginBackendFactory,
        ) -> Result<niralis_session::StartedSession, niralis_session::SessionError> {
            unreachable!("cancel state is mandatory")
        }
        fn begin_login_with_cancel(
            &self,
            request: niralis_session::UnauthenticatedLoginRequest,
            secret: niralis_session::LoginSecret,
            factory: &dyn niralis_session::LoginBackendFactory,
            cancel: niralis_session::AttemptCancelState,
        ) -> Result<niralis_session::StartedSession, niralis_session::SessionError> {
            self.catalog.reload(&self.config).unwrap();
            MockSessionLauncher.begin_login_with_cancel(request, secret, factory, cancel)
        }
    }
    let fx = super::profile_support::setup_profile_fixture();
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(
            MockAuthenticator,
            ReloadLauncher {
                catalog: fx.catalog.clone(),
                config: fx.config,
            },
        ),
        StubUserDirectory::default(),
        fx.catalog,
    );
    let authority = test_authority();
    assert!(matches!(
        handler.handle_authenticated(&authority, 1, login_request("test", &fx.public_id)),
        NiralisResponse::LoginOk { .. }
    ));
    assert_eq!(
        handler.cancel_authenticated(&authority, 2, 1),
        NiralisResponse::Error {
            message: "request is not cancellable".into()
        }
    );
}
