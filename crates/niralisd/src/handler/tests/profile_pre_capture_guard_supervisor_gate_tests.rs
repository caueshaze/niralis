use super::*;

#[test]
fn dead_prestarted_supervisor_blocks_real_entry_without_replacement() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::StartedSession;
    struct Backend;
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
            Err(LoginBackendError::InfrastructureFailed)
        }
        fn seat_generation(&self, _: &str) -> Option<u64> {
            Some(9)
        }
    }
    let executable =
        std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture path supplied by test runner");
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(
        std::path::Path::new(&executable),
    )
    .unwrap();
    assert_eq!(
        unsafe { libc::kill(child.pid().unwrap() as i32, libc::SIGKILL) },
        0
    );
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        Backend,
        StubUserDirectory::default(),
        CountingDirectory(resolves.clone()),
        coordinator,
    );
    let authority = super::super::profile_support::test_authority();
    let binding = super::super::profile_support::binding_from(&authority);
    for _ in 0..2 {
        super::super::super::super::transactions::begin(&handler.transactions, &binding).unwrap();
        assert_eq!(
            handle_login_with_mode_and_binding(
                &handler,
                "test".into(),
                "pw".into(),
                "session".into(),
                LaunchModeSelector::TrustedProfile {
                    profile_id: "profile".into()
                },
                Some(binding.clone()),
                None
            ),
            session_unavailable()
        );
        super::super::super::super::transactions::finish(&handler.transactions, &binding, false);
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
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
            Err(LoginBackendError::InfrastructureFailed)
        }
        fn seat_generation(&self, _: &str) -> Option<u64> {
            Some(9)
        }
    }
    let executable =
        std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture path supplied by test runner");
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(
        std::path::Path::new(&executable),
    )
    .unwrap();
    let coordinator =
        crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture_closed(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        Backend,
        StubUserDirectory::default(),
        CountingDirectory(resolves.clone()),
        coordinator,
    );
    let authority = super::super::profile_support::test_authority();
    let binding = super::super::profile_support::binding_from(&authority);
    super::super::super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            "session".into(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "profile".into()
            },
            Some(binding.clone()),
            None
        ),
        session_unavailable()
    );
    super::super::super::super::transactions::finish(&handler.transactions, &binding, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn authenticated_child_reaches_shared_arbiter_through_real_entry() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::profile_supervisor_candidate::{
        AuthenticatedProfileRequest, ProfileReservationOutcome,
    };
    use niralis_session::{
        PersistentSupervisorFixtureOptions, StartedSession, SupervisorFixtureBoundaryMode,
        WorkerSessionLauncher,
    };
    use std::{path::PathBuf, time::Duration};
    struct Backend(WorkerSessionLauncher);
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
            Err(LoginBackendError::InfrastructureFailed)
        }
        fn seat_generation(&self, seat: &str) -> Option<u64> {
            self.0.seat_generation(seat)
        }
        fn reserve_authenticated_profile(
            &self,
            request: AuthenticatedProfileRequest,
        ) -> ProfileReservationOutcome {
            self.0.reserve_authenticated_profile(request)
        }
        fn rollback_authenticated_profile(
            &self,
            r: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest,
        ) -> bool {
            self.0.rollback_authenticated_profile(r).is_ok()
        }
    }
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").unwrap();
    let child =
        niralis_session::profile_supervisor_candidate::prestart_fixture(std::path::Path::new(&exe))
            .unwrap();
    let launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: PathBuf::from("/bin/true"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: PathBuf::from("/bin/true"),
            timeout: Duration::from_secs(1),
            worker_environment: vec![],
            recovery_dir: root.path().join("recovery"),
            recovery_lock: root.path().join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .unwrap();
    launcher.seal_legacy_profile_admission().unwrap();
    let coordinator =
        crate::profile_supervisor::ProfileSupervisorCoordinator::from_arbiter_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        Backend(launcher.clone()),
        StubUserDirectory::default(),
        CountingDirectory(resolves.clone()),
        coordinator,
    );
    let authority = super::super::profile_support::test_authority();
    let binding = super::super::profile_support::binding_from(&authority);
    let attempt =
        super::super::super::super::transactions::begin(&handler.transactions, &binding).unwrap();
    let lifecycle = niralis_session::profile_supervisor_candidate::authority_lifecycle(
        &binding.connection_id,
        binding.connection_epoch,
        binding.request_id,
        attempt.identity().attempt_id,
    );
    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            "session".into(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "profile".into()
            },
            Some(binding),
            None
        ),
        session_unavailable()
    );
    // Capture gate closed: pre-capture rollback is proven untainted, so the
    // durable record is removed and the seat is released transactionally.
    assert!(!root
        .path()
        .join("admission")
        .join(format!("{lifecycle}.json"))
        .exists());
    assert!(launcher.fixture_reserve_traditional("seat0", "traditional-after-profile"));
    assert!(attempt.ensure_pre_admission().is_err());
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
}
