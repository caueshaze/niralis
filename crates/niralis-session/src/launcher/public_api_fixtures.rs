pub struct PersistentSupervisorFixtureOptions {
    pub worker_path: PathBuf,
    pub session_child_path: PathBuf,
    pub session_probe_path: PathBuf,
    pub timeout: Duration,
    pub worker_environment: Vec<(String, String)>,
    pub recovery_dir: PathBuf,
    pub recovery_lock: PathBuf,
    pub mode: SupervisorFixtureBoundaryMode,
}

impl WorkerSessionLauncher {
    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn enable_fixture_direct_probe_capability(&mut self) {
        self.fixture_allow_direct_probe_capability = true;
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn set_fixture_capability_owner_path(&mut self, path: PathBuf) {
        self.capability_owner_path = path;
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_drop_registration_reply(&mut self) {
        self.worker_environment.push(("NIRALIS_TEST_DROP_REGISTER_REPLY".into(), "1".into()));
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_hold_received_capability(&mut self, marker: &std::path::Path) {
        self.worker_environment.push(("NIRALIS_TEST_HOLD_RECEIVED_CAPABILITY".into(), marker.to_string_lossy().into_owned()));
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_mismatch_registration(&mut self) {
        self.worker_environment.push(("NIRALIS_TEST_MISMATCH_REGISTRATION".into(), "1".into()));
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_on_after_transfer(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.test_cancel_hooks.post_transfer.lock().unwrap() = Some(hook);
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_on_before_registration(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.test_cancel_hooks.pre_commit.lock().unwrap() = Some(hook);
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_on_after_registration(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.test_cancel_hooks.post_registration.lock().unwrap() = Some(hook);
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    #[allow(clippy::too_many_arguments)]
    pub fn fixture_start_pam_session_with_cancel(
        &self,
        request: crate::SessionRequest,
        launch_plan: crate::SessionExecPlan,
        expected_launch_mode: crate::SessionExecPlanMode,
        pam_service: String,
        password: crate::WorkerSecret,
        connection: Option<crate::LoginRequestBinding>,
        attempt_id_hint: u64,
        cancel: crate::AttemptCancelState,
    ) -> Result<crate::StartedSession, crate::SessionError> {
        self.start_pam_session_with_conversation_and_cancel(
            request,
            launch_plan,
            expected_launch_mode,
            pam_service,
            password,
            connection,
            None,
            attempt_id_hint,
            Some(cancel),
        )
    }
    /// Deliver the authenticated request and deliberately discard its response.
    pub fn fixture_drop_profile_reply(&self, request: crate::profile_supervisor_candidate::AuthenticatedProfileRequest) -> bool {
        let (result, receiver) = mpsc::channel();
        drop(receiver);
        let (binding, operation) = request.into_parts();
        operation == crate::profile_supervisor_candidate::ProfileOperation::Reserve && self.supervisor.sender.send(WorkerSupervisorMessage::ReserveProfile { binding, result }).is_ok()
    }
    /// Race the ordinary reservation path without involving a profile FD.
    pub fn fixture_reserve_traditional(&self, seat: &str, lifecycle: &str) -> bool {
        matches!(self.supervisor.reserve_seat_outcome(seat, lifecycle, false), SupervisorCallOutcome::Completed(_))
    }
    /// Starts the normal persistent launcher against a fixture-only physical
    /// smoke ledger. The caller must complete the PreviousBoot preflight
    /// before invoking this constructor.
    pub fn new_persistent_with_physical_previous_boot_smoke(
        worker_path: PathBuf,
        session_child_path: PathBuf,
        session_probe_path: PathBuf,
        timeout: Duration,
        worker_environment: Vec<(String, String)>,
        smoke: &PhysicalPreviousBootSmoke,
    ) -> Result<Self, SessionError> {
        smoke
            .assert_previous_boot_ready()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let ledger = PersistentRecoveryLedger::open(
            smoke.paths().recovery_dir(),
            smoke.paths().recovery_lock(),
        )
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        Ok(Self {
            worker_path,
            session_child_path,
            session_probe_path,
            capability_owner_path: PathBuf::from("/usr/libexec/niralis-capability-owner"),
            timeout,
            worker_environment,
            supervisor: Arc::new(WorkerSupervisor::new_with_persistent_ledger(
                Arc::new(LinuxSupervisorRecoveryProvider),
                ledger,
            )?),
            release_verifier: Arc::new(crate::SystemdPayloadScopeReleaseVerifier),
            active_attempts: Arc::new(crate::attempt_cancel::ActiveAttemptRegistry::default()),
            legacy_profile_gate: Arc::new(Mutex::new(LegacyProfileAdmissionGate::default())),
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            test_cancel_hooks: Arc::new(LauncherCancelTestHooks::default()),
            fixture_inherited_supervisor_control: false,
            fixture_supervisor_transport: false,
            fixture_recovery_provider: None,
            fixture_recovery_directory: None,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_allow_direct_probe_capability: false,
        })
    }

    pub fn new_persistent_supervisor_fixture_for_test(
        options: PersistentSupervisorFixtureOptions,
    ) -> Result<Self, SessionError> {
        Self::new_persistent_supervisor_fixture_with_seat(options, false)
    }
    /// Isolated integration harness: injects a synthetic logind snapshot, not a production fallback.
    pub fn new_profile_arbiter_fixture(options: PersistentSupervisorFixtureOptions) -> Result<Self, SessionError> {
        Self::new_persistent_supervisor_fixture_with_seat(options, true)
    }
    fn new_persistent_supervisor_fixture_with_seat(options: PersistentSupervisorFixtureOptions, discover_fixture_seat: bool) -> Result<Self, SessionError> {
        let PersistentSupervisorFixtureOptions {
            worker_path,
            session_child_path,
            session_probe_path,
            timeout,
            worker_environment,
            recovery_dir,
            recovery_lock,
            mode,
        } = options;
        let ledger = PersistentRecoveryLedger::open(&recovery_dir, recovery_lock)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let mut provider = SupervisorFixtureRecoveryProvider::successful();
        provider.mode = mode;
        provider.operation_log = recovery_dir
            .parent()
            .map(|path| path.join("operations.log"));
        let provider = Arc::new(provider);
        Ok(Self {
            worker_path,
            session_child_path,
            session_probe_path,
            capability_owner_path: PathBuf::from("/usr/libexec/niralis-capability-owner"),
            timeout,
            worker_environment,
            supervisor: Arc::new(WorkerSupervisor::new_with_persistent_ledger_fixture(provider, ledger, discover_fixture_seat)),
            release_verifier: Arc::new(crate::SystemdPayloadScopeReleaseVerifier),
            active_attempts: Arc::new(crate::attempt_cancel::ActiveAttemptRegistry::default()),
            legacy_profile_gate: Arc::new(Mutex::new(LegacyProfileAdmissionGate::default())),
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            test_cancel_hooks: Arc::new(LauncherCancelTestHooks::default()),
            fixture_supervisor_transport: false,
            fixture_inherited_supervisor_control: false,
            fixture_recovery_provider: None,
            fixture_recovery_directory: None,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_allow_direct_probe_capability: false,
        })
    }
}
