use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use niralis_discovery::{DiscoveryError, LaunchModeSelector, ResolvedSessionLaunchSpec, SessionDirectory};
use niralis_protocol::SessionInfo;
use super::support::{CountingLoginBackend, StubUserDirectory};
use crate::config::Config;
use crate::handler::DaemonHandler;
use crate::handler::login::{handle_login_with_mode_and_binding, session_unavailable};
use crate::login_backend::LoginBackendError;

struct CountingDirectory(Arc<AtomicUsize>);
impl SessionDirectory for CountingDirectory {
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> { Ok(Vec::new()) }
    fn find_session(&self, _: &str) -> Result<Option<SessionInfo>, DiscoveryError> { Ok(None) }
    fn resolve_launch_spec(&self, _: &str) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst); Ok(None)
    }
    fn resolve_session_launch(&self, _: &str, _: &LaunchModeSelector) -> Result<Option<niralis_discovery::ResolvedSessionLaunch>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst); Ok(None)
    }
}

#[test]
fn real_entry_blocks_concurrent_profile_requests_before_any_resolution() {
    let resolves = Arc::new(AtomicUsize::new(0));
    let backend = CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
    let calls = backend.calls.clone();
    let handler = DaemonHandler::new(Config::default(), backend, StubUserDirectory::default(), CountingDirectory(resolves.clone()));
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let h = &handler;
            scope.spawn(move || {
                assert_eq!(handle_login_with_mode_and_binding(h, "test".into(), "pw".into(), "session".into(),
                    LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, None, None), session_unavailable());
            });
        }
    });
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // Reusing the same request identity after transaction completion must not
    // turn an absent supervisor into authority for a reconnect/retry.
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    for _ in 0..2 {
        super::super::transactions::begin(&handler.transactions, &binding).unwrap();
        assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
            LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding.clone()), None), session_unavailable());
        super::super::transactions::finish(&handler.transactions, &binding, false);
    }
    let mut reconnected = binding.clone();
    reconnected.connection_id = "conn-reconnected".to_string();
    reconnected.connection_epoch += 1;
    super::super::transactions::begin(&handler.transactions, &reconnected).unwrap();
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
        LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(reconnected.clone()), None), session_unavailable());
    super::super::transactions::finish(&handler.transactions, &reconnected, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
    let _ = handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(), LaunchModeSelector::Traditional, None, None);
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn injected_prestarted_process_reaches_real_entry_once_under_concurrency() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::{LoginRequestBinding, StartedSession};
    struct Backend;
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> { Err(LoginBackendError::InfrastructureFailed) }
        fn seat_generation(&self, _: &str) -> Option<u64> { Some(9) }
    }
    let executable = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture path is supplied explicitly by test runner");
    // This occurs before constructing the directory and before any test capture.
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&executable)).unwrap();
    let child_pid = child.pid().unwrap();
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(Config::default(), Backend, StubUserDirectory::default(), CountingDirectory(resolves.clone()), coordinator);
    let bindings: Vec<_> = (1..=8).map(|i| LoginRequestBinding {
        connection_id: format!("fixture-{i}"), connection_epoch: 1, request_id: i, seat: "seat0".into(),
    }).collect();
    for binding in &bindings { super::super::transactions::begin(&handler.transactions, binding).unwrap(); }
    std::thread::scope(|scope| {
        for binding in &bindings {
            let h = &handler;
            scope.spawn(move || {
                assert_eq!(handle_login_with_mode_and_binding(h, "test".into(), "pw".into(), "session".into(),
                    LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding.clone()), None), session_unavailable());
            });
        }
    });
    // Exactly one transaction bound the process and reached resolution. The
    // directory returns None; no profile executable or authority is delivered.
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
    for binding in &bindings { super::super::transactions::finish(&handler.transactions, binding, false); }
    assert_eq!(unsafe { libc::kill(child_pid as i32, libc::SIGKILL) }, 0);
    let retry = LoginRequestBinding { connection_id: "retry-after-death".into(), connection_epoch: 2, request_id: 99, seat: "seat0".into() };
    super::super::transactions::begin(&handler.transactions, &retry).unwrap();
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
        LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(retry.clone()), None), session_unavailable());
    super::super::transactions::finish(&handler.transactions, &retry, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn dead_prestarted_supervisor_blocks_real_entry_without_replacement() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::StartedSession;
    struct Backend;
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> { Err(LoginBackendError::InfrastructureFailed) }
        fn seat_generation(&self, _: &str) -> Option<u64> { Some(9) }
    }
    let executable = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture path supplied by test runner");
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&executable)).unwrap();
    assert_eq!(unsafe { libc::kill(child.pid().unwrap() as i32, libc::SIGKILL) }, 0);
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(Config::default(), Backend, StubUserDirectory::default(), CountingDirectory(resolves.clone()), coordinator);
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    for _ in 0..2 {
        super::super::transactions::begin(&handler.transactions, &binding).unwrap();
        assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
            LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding.clone()), None), session_unavailable());
        super::super::transactions::finish(&handler.transactions, &binding, false);
    }
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn authenticated_child_alone_does_not_open_production_gate() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::StartedSession;
    struct Backend;
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> { Err(LoginBackendError::InfrastructureFailed) }
        fn seat_generation(&self, _: &str) -> Option<u64> { Some(9) }
    }
    let executable = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture path supplied by test runner");
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&executable)).unwrap();
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture_closed(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(Config::default(), Backend, StubUserDirectory::default(), CountingDirectory(resolves.clone()), coordinator);
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
        LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding.clone()), None), session_unavailable());
    super::super::transactions::finish(&handler.transactions, &binding, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn authenticated_child_reaches_shared_arbiter_through_real_entry() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher, StartedSession};
    use niralis_session::profile_supervisor_candidate::{AuthenticatedProfileRequest, ProfileReservationOutcome};
    use std::{path::PathBuf, time::Duration};
    struct Backend(WorkerSessionLauncher);
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> { Err(LoginBackendError::InfrastructureFailed) }
        fn seat_generation(&self, seat: &str) -> Option<u64> { self.0.seat_generation(seat) }
        fn reserve_authenticated_profile(&self, request: AuthenticatedProfileRequest) -> ProfileReservationOutcome { self.0.reserve_authenticated_profile(request) }
        fn rollback_authenticated_profile(&self, r: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest) -> bool { self.0.rollback_authenticated_profile(r).is_ok() }
    }
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").unwrap();
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&exe)).unwrap();
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"), timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.path().join("recovery"), recovery_lock: root.path().join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    }).unwrap();
    launcher.seal_legacy_profile_admission().unwrap();
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_arbiter_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(Config::default(), Backend(launcher.clone()), StubUserDirectory::default(), CountingDirectory(resolves.clone()), coordinator);
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    let attempt = super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    let lifecycle = niralis_session::profile_supervisor_candidate::authority_lifecycle(&binding.connection_id, binding.connection_epoch, binding.request_id, attempt.identity().attempt_id);
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(), LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding), None), session_unavailable());
    // Capture gate closed: pre-capture rollback is proven untainted, so the
    // durable record is removed and the seat is released transactionally.
    assert!(!root.path().join("admission").join(format!("{lifecycle}.json")).exists());
    assert!(launcher.fixture_reserve_traditional("seat0", "traditional-after-profile"));
    assert!(attempt.ensure_pre_admission().is_err());
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn integrated_capture_intent_then_ticket_scoped_resolution_then_verified_rollback() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher, StartedSession};
    use niralis_session::profile_supervisor_candidate::{AuthenticatedProfileCaptureIntentRequest, AuthenticatedProfileRequest, AuthenticatedProfileRollbackRequest, ProfileReservationOutcome};
    use std::{path::PathBuf, time::Duration};
    struct Backend(WorkerSessionLauncher);
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> { Err(LoginBackendError::InfrastructureFailed) }
        fn seat_generation(&self, seat: &str) -> Option<u64> { self.0.seat_generation(seat) }
        fn reserve_authenticated_profile(&self, r: AuthenticatedProfileRequest) -> ProfileReservationOutcome { self.0.reserve_authenticated_profile(r) }
        fn authorize_authenticated_profile_capture(&self, r: AuthenticatedProfileCaptureIntentRequest) -> Option<niralis_discovery::ProfileCaptureTicket> { self.0.authorize_authenticated_profile_capture(r).ok() }
        fn rollback_authenticated_profile(&self, r: AuthenticatedProfileRollbackRequest) -> bool { self.0.rollback_authenticated_profile(r).is_ok() }
    }
    struct LimitedDirectory(CountingDirectory);
    impl SessionDirectory for LimitedDirectory {
        fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> { self.0.list_sessions() }
        fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> { self.0.find_session(id) }
        fn resolve_launch_spec(&self, id: &str) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> { self.0.resolve_launch_spec(id) }
        fn resolve_session_launch(&self, id: &str, m: &LaunchModeSelector) -> Result<Option<niralis_discovery::ResolvedSessionLaunch>, DiscoveryError> { self.0.resolve_session_launch(id, m) }
        fn uses_bounded_profile_capture_limiter(&self) -> bool { true }
    }
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").unwrap();
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&exe)).unwrap();
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"), timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.path().join("recovery"), recovery_lock: root.path().join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    }).unwrap();
    launcher.seal_legacy_profile_admission().unwrap();
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_integrated_arbiter_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(Config::default(), Backend(launcher.clone()), StubUserDirectory::default(), LimitedDirectory(CountingDirectory(resolves.clone())), coordinator);
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    let attempt = super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    let lifecycle = niralis_session::profile_supervisor_candidate::authority_lifecycle(&binding.connection_id, binding.connection_epoch, binding.request_id, attempt.identity().attempt_id);
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(), LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding), None), session_unavailable());
    assert_eq!(resolves.load(Ordering::SeqCst), 1, "resolution ran only after durable intent, under the ticket");
    assert!(!root.path().join("admission").join(format!("{lifecycle}.json")).exists());
    assert!(launcher.fixture_reserve_traditional("seat0", "traditional-after-integrated-rollback"));
    assert!(attempt.ensure_pre_admission().is_err());
}
