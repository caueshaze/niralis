use super::*;

#[test]
fn integrated_capture_intent_then_ticket_scoped_resolution_then_verified_rollback() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::profile_supervisor_candidate::{
        AuthenticatedProfileCaptureIntentRequest, AuthenticatedProfileRequest,
        AuthenticatedProfileRollbackRequest, ProfileReservationOutcome,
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
            r: AuthenticatedProfileRequest,
        ) -> ProfileReservationOutcome {
            self.0.reserve_authenticated_profile(r)
        }
        fn authorize_authenticated_profile_capture(
            &self,
            r: AuthenticatedProfileCaptureIntentRequest,
        ) -> Option<niralis_discovery::ProfileCaptureTicket> {
            self.0.authorize_authenticated_profile_capture(r).ok()
        }
        fn rollback_authenticated_profile(&self, r: AuthenticatedProfileRollbackRequest) -> bool {
            self.0.rollback_authenticated_profile(r).is_ok()
        }
    }
    struct LimitedDirectory(CountingDirectory);
    impl SessionDirectory for LimitedDirectory {
        fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
            self.0.list_sessions()
        }
        fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
            self.0.find_session(id)
        }
        fn resolve_launch_spec(
            &self,
            id: &str,
        ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
            self.0.resolve_launch_spec(id)
        }
        fn resolve_session_launch(
            &self,
            id: &str,
            m: &LaunchModeSelector,
        ) -> Result<Option<niralis_discovery::ResolvedSessionLaunch>, DiscoveryError> {
            self.0.resolve_session_launch(id, m)
        }
        fn uses_bounded_profile_capture_limiter(&self) -> bool {
            true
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
        crate::profile_supervisor::ProfileSupervisorCoordinator::from_integrated_arbiter_fixture(
            child,
        );
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        Backend(launcher.clone()),
        StubUserDirectory::default(),
        LimitedDirectory(CountingDirectory(resolves.clone())),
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
    assert_eq!(
        resolves.load(Ordering::SeqCst),
        1,
        "resolution ran only after durable intent, under the ticket"
    );
    assert!(!root
        .path()
        .join("admission")
        .join(format!("{lifecycle}.json"))
        .exists());
    assert!(launcher.fixture_reserve_traditional("seat0", "traditional-after-integrated-rollback"));
    assert!(attempt.ensure_pre_admission().is_err());
}
