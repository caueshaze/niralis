impl WorkerSessionLauncher {
    /// The child can request an operation; the existing supervisor remains the
    /// only seat/ledger writer and retains the lease on an absent response.
    pub fn reserve_authenticated_profile(&self, request: crate::profile_supervisor_candidate::AuthenticatedProfileRequest) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        let (result, receiver) = mpsc::channel();
        let (binding, operation) = request.into_parts();
        if operation != crate::profile_supervisor_candidate::ProfileOperation::Reserve { return Outcome::Unavailable; }
        if self.supervisor.sender.send(WorkerSupervisorMessage::ReserveProfile { binding, result }).is_err() { return Outcome::Indeterminate; }
        receiver.recv_timeout(Duration::from_secs(7)).unwrap_or(Outcome::Indeterminate)
    }
    /// Persist capture intent through the single arbiter; returns the only
    /// ticket under which resolution and capture may run.
    pub fn authorize_authenticated_profile_capture(&self, request: crate::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest) -> Result<niralis_discovery::ProfileCaptureTicket, SessionError> {
        let (result, receiver) = mpsc::channel();
        let binding = request.into_binding();
        self.supervisor.sender.send(WorkerSupervisorMessage::AuthorizeProfileCapture { binding, result }).map_err(|_| SessionError::WorkerIoFailed)?;
        receiver.recv_timeout(Duration::from_secs(7)).map_err(|_| SessionError::WorkerRecoveryIncomplete)?
    }
    /// Rollback frees the seat only on `Ok`; any error means retained.
    pub fn rollback_authenticated_profile(&self, request: crate::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        let (binding, proof, ticket) = request.into_parts();
        self.supervisor.sender.send(WorkerSupervisorMessage::RollbackProfile { binding, proof, ticket, result }).map_err(|_| SessionError::WorkerIoFailed)?;
        receiver.recv_timeout(Duration::from_secs(7)).map_err(|_| SessionError::WorkerRecoveryIncomplete)?
    }
    /// Roll back a child-authorized launch handoff that failed pre-claim checks
    /// before any worker spawn or descriptor transfer occurred.
    pub fn rollback_unclaimed_profile_handoff(
        &self,
        handoff: crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
        cancel: &crate::AttemptCancelState,
    ) -> crate::RecoveryOutcome {
        let cancelled = cancel.is_cancellation_requested();
        let (binding, ticket) = handoff.into_parts();
        let Ok(proof) = cancel.dispose_unsent_executable_for_rollback(cancel.identity()) else {
            let _ = cancel.finish_arbiter_rollback(cancelled, crate::RecoveryOutcome::Indeterminate);
            return crate::RecoveryOutcome::Indeterminate;
        };
        let (result, receiver) = mpsc::channel();
        let proof = crate::profile_supervisor_candidate::ProfileRollbackDisposalProof::InProcessDisposedBeforeTransfer { proof };
        let released = self
            .supervisor
            .sender
            .send(WorkerSupervisorMessage::RollbackProfile {
                binding,
                proof,
                ticket: Some(ticket),
                result,
            })
            .is_ok()
            && matches!(receiver.recv_timeout(Duration::from_secs(7)), Ok(Ok(())));
        let outcome = if released {
            crate::RecoveryOutcome::Completed
        } else {
            crate::RecoveryOutcome::Indeterminate
        };
        let _ = cancel.finish_arbiter_rollback(cancelled, outcome);
        outcome
    }
    /// Query only; missing or unreadable state is indeterminate and never frees a seat.
    pub fn query_authenticated_profile(&self, request: crate::profile_supervisor_candidate::AuthenticatedProfileRequest) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::{ProfileOperation, ProfileReservationOutcome as Outcome};
        let (binding, operation) = request.into_parts();
        if operation != ProfileOperation::Query { return Outcome::Unavailable; }
        let (result, receiver) = mpsc::channel();
        if self.supervisor.sender.send(WorkerSupervisorMessage::QueryProfile { binding, result }).is_err() { return Outcome::Indeterminate; }
        receiver.recv_timeout(Duration::from_secs(7)).unwrap_or(Outcome::Indeterminate)
    }
    /// Irreversible local cutover. It fails if any legacy profile attempt has
    /// started, so no in-flight old admission can overlap the new owner.
    pub fn seal_legacy_profile_admission(&self) -> Result<(), SessionError> {
        let mut gate = self.legacy_profile_gate.lock().map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        if gate.seal() { Ok(()) } else { Err(SessionError::WorkerRecoveryIncomplete) }
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn fixture_begin_legacy_profile_admission(&self) -> bool {
        self.legacy_profile_gate.lock().map(|mut gate| gate.begin()).unwrap_or(false)
    }

    pub fn new(
        worker_path: PathBuf,
        session_child_path: PathBuf,
        session_probe_path: PathBuf,
        timeout: Duration,
        worker_environment: Vec<(String, String)>,
    ) -> Result<Self, SessionError> {
        if !worker_path.is_absolute()
            || !session_child_path.is_absolute()
            || !session_probe_path.is_absolute()
        {
            return Err(SessionError::InvalidWorkerPath);
        }
        Ok(Self {
            worker_path,
            session_child_path,
            session_probe_path,
            capability_owner_path: PathBuf::from("/usr/libexec/niralis-capability-owner"),
            timeout,
            worker_environment,
            supervisor: Arc::new(WorkerSupervisor::new()),
            release_verifier: Arc::new(crate::SystemdPayloadScopeReleaseVerifier),
            active_attempts: Arc::new(crate::attempt_cancel::ActiveAttemptRegistry::default()),
            legacy_profile_gate: Arc::new(Mutex::new(LegacyProfileAdmissionGate::default())),
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            test_cancel_hooks: Arc::new(LauncherCancelTestHooks::default()),
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_supervisor_transport: false,
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_inherited_supervisor_control: false,
            #[cfg(any(
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_recovery_provider: None,
            #[cfg(any(feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
            fixture_recovery_directory: None,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_allow_direct_probe_capability: false,
        })
    }

    pub fn with_capability_owner_path(mut self, path: PathBuf) -> Result<Self, SessionError> {
        if !path.is_absolute() {
            return Err(SessionError::InvalidWorkerPath);
        }
        self.capability_owner_path = path;
        Ok(self)
    }

    pub fn new_persistent(
        worker_path: PathBuf,
        session_child_path: PathBuf,
        session_probe_path: PathBuf,
        timeout: Duration,
        worker_environment: Vec<(String, String)>,
    ) -> Result<Self, SessionError> {
        if !worker_path.is_absolute()
            || !session_child_path.is_absolute()
            || !session_probe_path.is_absolute()
        {
            return Err(SessionError::InvalidWorkerPath);
        }
        let ledger = PersistentRecoveryLedger::open(DEFAULT_RECOVERY_DIR, DEFAULT_RECOVERY_LOCK)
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
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_supervisor_transport: false,
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_inherited_supervisor_control: false,
            #[cfg(any(
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_recovery_provider: None,
            #[cfg(any(feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
            fixture_recovery_directory: None,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_allow_direct_probe_capability: false,
        })
    }

    #[cfg(test)]
    pub(in crate::launcher) fn new_persistent_with_precommit_store_for_test(
        worker_path: PathBuf,
        session_child_path: PathBuf,
        session_probe_path: PathBuf,
        timeout: Duration,
        worker_environment: Vec<(String, String)>,
        ledger: PersistentRecoveryLedger,
        precommit_store: Arc<Mutex<PreCommitRuntimeStore>>,
    ) -> Result<Self, SessionError> {
        Self::new_persistent_with_precommit_provider_for_test(
            worker_path,
            session_child_path,
            session_probe_path,
            timeout,
            worker_environment,
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            ledger,
            precommit_store,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::launcher) fn new_persistent_with_precommit_provider_for_test(
        worker_path: PathBuf,
        session_child_path: PathBuf,
        session_probe_path: PathBuf,
        timeout: Duration,
        worker_environment: Vec<(String, String)>,
        provider: Arc<SupervisorFixtureRecoveryProvider>,
        ledger: PersistentRecoveryLedger,
        precommit_store: Arc<Mutex<PreCommitRuntimeStore>>,
    ) -> Result<Self, SessionError> {
        if !worker_path.is_absolute()
            || !session_child_path.is_absolute()
            || !session_probe_path.is_absolute()
        {
            return Err(SessionError::InvalidWorkerPath);
        }
        Ok(Self {
            worker_path,
            session_child_path,
            session_probe_path,
            capability_owner_path: PathBuf::from("/usr/libexec/niralis-capability-owner"),
            timeout,
            worker_environment,
            supervisor: Arc::new(
                WorkerSupervisor::new_with_persistent_ledger_and_precommit_store_for_test(
                    provider,
                    ledger,
                    precommit_store,
                ),
            ),
            release_verifier: Arc::new(crate::SystemdPayloadScopeReleaseVerifier),
            active_attempts: Arc::new(crate::attempt_cancel::ActiveAttemptRegistry::default()),
            legacy_profile_gate: Arc::new(Mutex::new(LegacyProfileAdmissionGate::default())),
            test_cancel_hooks: Arc::new(LauncherCancelTestHooks::default()),
            fixture_supervisor_transport: false,
            fixture_inherited_supervisor_control: false,
            #[cfg(any(feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
            fixture_recovery_provider: None,
            #[cfg(any(feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
            fixture_recovery_directory: None,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_allow_direct_probe_capability: false,
        })
    }

    #[cfg(any(test, feature = "integration-test-control"))]
    pub fn set_payload_scope_release_verifier_for_test(
        &mut self,
        verifier: Arc<dyn crate::PayloadScopeReleaseVerifier>,
    ) {
        self.release_verifier = verifier;
    }

    #[cfg(any(
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    pub fn use_supervisor_test_fixture_for_test(&mut self) {
        self.use_supervisor_test_fixture_mode_for_test(
            SupervisorFixtureBoundaryMode::AlreadyEmpty,
            true,
        );
    }

    #[cfg(any(
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    pub fn use_supervisor_test_fixture_mode_for_test(
        &mut self,
        mode: SupervisorFixtureBoundaryMode,
        logind_already_gone: bool,
    ) {
        let mut provider = SupervisorFixtureRecoveryProvider::successful();
        provider.mode = mode;
        provider.logind_already_gone = logind_already_gone;
        if matches!(mode, SupervisorFixtureBoundaryMode::EbusyQuarantine) {
            provider.vt_result = Err(SupervisorRecoveryError::VtDisallocateBusy);
        }
        let provider = Arc::new(provider);
        let directory = tempfile::tempdir().expect("supervisor fixture recovery directory");
        let ledger = PersistentRecoveryLedger::open(
            directory.path().join("records"),
            directory.path().join("lock"),
        )
        .expect("supervisor fixture recovery ledger");
        self.supervisor = Arc::new(WorkerSupervisor::new_with_persistent_ledger_fixture(
            provider.clone(),
            ledger,
            false,
        ));
        self.fixture_recovery_provider = Some(provider);
        self.fixture_recovery_directory = Some(Arc::new(directory));
    }

    #[cfg(any(feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
    pub fn fixture_admission_directory_for_test(&self) -> Option<PathBuf> {
        self.fixture_recovery_directory.as_ref().map(|dir| dir.path().join("admission"))
    }

    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    pub fn use_fixture_supervisor_transport_for_test(&mut self) {
        self.fixture_supervisor_transport = true;
    }

    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    pub fn use_inherited_supervisor_control_for_test(&mut self) {
        self.fixture_inherited_supervisor_control = true;
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn register_supervisor_fixture_payload_members_for_test(
        &self,
        members: &[u32],
    ) -> Result<(), SessionError> {
        let provider = self
            .fixture_recovery_provider
            .as_ref()
            .ok_or(SessionError::WorkerProtocolFailed)?;
        let mut registered = provider
            .payload_members
            .lock()
            .map_err(|_| SessionError::WorkerIoFailed)?;
        registered.clear();
        registered.extend_from_slice(members);
        Ok(())
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn arm_supervisor_fixture_prepare_gate_for_test(&self) -> Result<(), SessionError> {
        use std::sync::atomic::Ordering;
        let provider = self
            .fixture_recovery_provider
            .as_ref()
            .ok_or(SessionError::WorkerProtocolFailed)?;
        provider.prepare_gate_enabled.store(true, Ordering::SeqCst);
        Ok(())
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn release_supervisor_fixture_prepare_gate_for_test(&self) -> Result<(), SessionError> {
        let provider = self
            .fixture_recovery_provider
            .as_ref()
            .ok_or(SessionError::WorkerProtocolFailed)?;
        signal_fixture_completion(&provider.prepare_gate);
        Ok(())
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn wait_for_supervisor_fixture_recovery_for_test(
        &self,
        timeout: Duration,
    ) -> Result<SupervisorFixtureSnapshot, SessionError> {
        use std::sync::atomic::Ordering;
        let provider = self
            .fixture_recovery_provider
            .as_ref()
            .ok_or(SessionError::WorkerProtocolFailed)?;
        let mut descriptor = libc::pollfd {
            fd: provider.completion_event.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                timeout.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if result <= 0 || descriptor.revents & libc::POLLIN == 0 {
            return Err(SessionError::WorkerTimedOut);
        }
        let mut value = 0u64;
        let _ = unsafe {
            libc::read(
                provider.completion_event.as_raw_fd(),
                (&mut value as *mut u64).cast(),
                std::mem::size_of::<u64>(),
            )
        };
        Ok(SupervisorFixtureSnapshot {
            prepares: provider.counters.prepares.load(Ordering::SeqCst),
            emergency_kills: provider.counters.emergency_kills.load(Ordering::SeqCst),
            proofs: provider.counters.proofs.load(Ordering::SeqCst),
            unrefs: provider.counters.unrefs.load(Ordering::SeqCst),
            logind_terminations: provider.counters.logind_terminations.load(Ordering::SeqCst),
            vt_recoveries: provider.counters.vt_recoveries.load(Ordering::SeqCst),
        })
    }

    pub fn worker_path(&self) -> &Path {
        &self.worker_path
    }

    /// Current authority generation for a validated physical seat.  `None`
    /// means absent, reconciling, or unavailable and must invalidate a greeter
    /// connection rather than be treated as a transient success.
    pub fn startup_capture_state(&self) -> Result<niralis_discovery::ProfileCaptureStartupState, SessionError> { self.supervisor.startup_capture_state() }

    pub fn observe_seat(&self, seat: &str) -> crate::SeatObservation { self.supervisor.observe_seat(seat) }

    pub fn seat_generation(&self, seat: &str) -> Option<u64> {
        self.supervisor.seat_generation(seat)
    }

    pub fn terminate_session(&self, session: StartedSession) -> Result<(), SessionError> {
        self.supervisor.terminate(session)
    }

    #[cfg(any(test, feature = "integration-test-control"))]
    pub fn terminate_runtime_session_for_test(
        &self,
        runtime_id: RuntimeSessionId,
    ) -> Result<(), SessionError> {
        self.supervisor.terminate_runtime(runtime_id)
    }

    pub fn shutdown_sessions(&self) {
        let _ = self
            .supervisor
            .sender
            .send(WorkerSupervisorMessage::Shutdown);
    }

    pub fn cancel_attempt(&self, binding: &crate::LoginRequestBinding) -> crate::CancellationRequest {
        self.active_attempts.cancel(binding)
    }

    pub fn cancel_login(&self, binding: &crate::LoginRequestBinding) -> bool {
        matches!(
            self.cancel_attempt(binding),
            crate::CancellationRequest::Accepted | crate::CancellationRequest::AlreadyRequested
        )
    }

    pub fn start_pam_session(
        &self,
        request: SessionRequest,
        launch_plan: crate::SessionExecPlan,
        pam_service: String,
        password: WorkerSecret,
        connection: Option<crate::LoginRequestBinding>,
    ) -> Result<StartedSession, SessionError> {
        #[cfg(any(test, feature = "integration-test-control", feature = "supervisor-test-fixtures"))]
        let connection = connection.or_else(|| {
            Some(crate::LoginRequestBinding {
                connection_id: "test-fixture-connection".into(),
                connection_epoch: 1,
                request_id: 1,
                seat: "test-fixture-seat".into(),
            })
        });
        self.start_pam_session_with_conversation(request, launch_plan, pam_service, password, connection, None)
    }

    pub fn start_pam_session_with_cancel(
        &self,
        request: SessionRequest,
        launch_plan: crate::SessionExecPlan,
        pam_service: String,
        password: WorkerSecret,
        connection: Option<crate::LoginRequestBinding>,
        cancel: crate::AttemptCancelState,
    ) -> Result<StartedSession, SessionError> {
        self.start_pam_session_with_conversation_and_cancel(
            request,
            launch_plan,
            crate::SessionExecPlanMode::Traditional,
            pam_service,
            password,
            connection,
            None,
            0,
            Some(cancel),
        )
    }

    pub(crate) fn start_pam_session_with_conversation(
        &self,
        request: SessionRequest,
        launch_plan: crate::SessionExecPlan,
        pam_service: String,
        password: WorkerSecret,
        connection: Option<crate::LoginRequestBinding>,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
    ) -> Result<StartedSession, SessionError> {
        self.start_pam_session_with_conversation_and_cancel(
            request,
            launch_plan,
            crate::SessionExecPlanMode::Traditional,
            pam_service,
            password,
            connection,
            conversation,
            0,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_pam_session_with_conversation_and_cancel(
        &self,
        request: SessionRequest,
        launch_plan: crate::SessionExecPlan,
        expected_launch_mode: crate::SessionExecPlanMode,
        pam_service: String,
        password: WorkerSecret,
        connection: Option<crate::LoginRequestBinding>,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        attempt_id_hint: u64,
        cancel: Option<crate::AttemptCancelState>,
    ) -> Result<StartedSession, SessionError> {
        self.start_worker_with_conversation_and_cancel(
            WorkerRequest::PamSession(crate::WorkerPamSessionRequest { probe_rendezvous: None, expected_verity: None,
                request: request.clone(),
                connection,
                launch_plan: Box::new(launch_plan),
                expected_launch_mode,
                pam_service,
                password,
                session_child_path: Box::new(self.session_child_path.clone()),
                session_probe_path: Box::new(self.session_probe_path.clone()),
                control_path: Box::new(PathBuf::new()),
                worker_id: String::new(),
                launcher_pid: 0,
                transaction: Box::new(crate::WorkerTransactionIdentity {
                    transaction_id: String::new(),
                    admission_attempt_id: 0,
                    lifecycle_id: String::new(),
                    seat: String::new(),
                    seat_generation: 0,
                    stage: "reserved".into(),
                }),
            }),
            expected_started_session(&request),
            true,
            conversation,
            attempt_id_hint,
            cancel,
        )
        .map(|(session, _)| session)
    }

    pub fn begin_login_with_conversation_and_cancel(
        &self,
        request: crate::UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        _factory: &dyn crate::LoginBackendFactory,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        cancel: crate::AttemptCancelState,
    ) -> Result<crate::LoginStartOutcome, crate::SessionError> {
        if request.attempt_id != cancel.identity().attempt_id
            || request.connection.as_ref().map(|b| b.request_id) != Some(cancel.identity().request_id)
        {
            let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
            return Err(crate::SessionError::WorkerProtocolFailed);
        }
        if let Err(err) = request.validate() {
            let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
            return Err(err);
        }
        let connection = request.connection.clone();
        let attempt_id = request.attempt_id;
        let plan = request
            .launch_plan
            .ok_or(crate::SessionError::WorkerProtocolFailed)?;
        self.start_pam_session_with_conversation_and_cancel(
            crate::SessionRequest {
                username: request.username,
                session: request.session,
            },
            plan,
            request.expected_launch_mode,
            request.pam_service.unwrap_or_else(|| "niralis".to_owned()),
            secret.into(),
            connection,
            conversation,
            attempt_id,
            Some(cancel),
        )
    }

    pub fn begin_authenticated_profile_login(
        &self,
        request: crate::UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        cancel: crate::AttemptCancelState,
        reservation: crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> Result<crate::LoginStartOutcome, crate::SessionError> {
        if self.seal_legacy_profile_admission().is_err() {
            let _ = self.rollback_unclaimed_profile_handoff(reservation, &cancel);
            return Err(crate::SessionError::WorkerRecoveryIncomplete);
        }
        let username = request.username.as_bytes();
        let valid = !username.is_empty()
            && username.len() <= 256
            && !username.contains(&0)
            && request.username.trim() == request.username
            && !request.session.id.is_empty()
            && request.session.id.len() <= 256
            && !request.session.id.as_bytes().contains(&0)
            && request.attempt_id != 0
            && request.expected_launch_mode == crate::SessionExecPlanMode::TrustedProfile
            && request.attempt_id == cancel.identity().attempt_id
            && request.attempt_id == reservation.binding().attempt
            && request.connection.as_ref().is_some_and(|conn| {
                conn.request_id == cancel.identity().request_id
                    && conn.seat == reservation.binding().seat
                    && crate::profile_supervisor_candidate::authority_lifecycle(
                        &conn.connection_id,
                        conn.connection_epoch,
                        conn.request_id,
                        request.attempt_id,
                    ) == reservation.binding().lifecycle
            })
            && request.launch_plan.as_ref().is_some_and(|plan| {
                plan.validate_for_expected_mode(crate::SessionExecPlanMode::TrustedProfile)
                    .is_ok()
                    && plan
                        .validate_request_binding(request.attempt_id, request.connection.as_ref())
                        .is_ok()
                    && plan.trusted_profile.as_deref().is_some_and(|profile| {
                        profile.pre_admission_seat_generation == reservation.binding().generation
                            && cancel.matches_bound_profile_contract(profile)
                    })
            });
        if !valid {
            let cancelled = cancel.is_cancellation_requested();
            let outcome = self.rollback_unclaimed_profile_handoff(reservation, &cancel);
            return Err(if cancelled {
                map_cancel_recovery_error(outcome)
            } else if outcome == crate::RecoveryOutcome::Completed {
                crate::SessionError::WorkerProtocolFailed
            } else {
                crate::SessionError::WorkerRecoveryIncomplete
            });
        }
        let connection = request.connection;
        let attempt_id = request.attempt_id;
        let plan = request
            .launch_plan
            .ok_or(crate::SessionError::WorkerProtocolFailed)?;
        let pam_request = crate::SessionRequest {
            username: request.username,
            session: request.session,
        };
        self.start_worker_with_conversation_cancel_and_handoff(
            WorkerRequest::PamSession(crate::WorkerPamSessionRequest {
                probe_rendezvous: None,
                expected_verity: None,
                request: pam_request.clone(),
                connection,
                launch_plan: Box::new(plan),
                expected_launch_mode: crate::SessionExecPlanMode::TrustedProfile,
                pam_service: request.pam_service.unwrap_or_else(|| "niralis".to_owned()),
                password: secret.into(),
                session_child_path: Box::new(self.session_child_path.clone()),
                session_probe_path: Box::new(self.session_probe_path.clone()),
                control_path: Box::new(PathBuf::new()),
                worker_id: String::new(),
                launcher_pid: 0,
                transaction: Box::new(crate::WorkerTransactionIdentity {
                    transaction_id: String::new(),
                    admission_attempt_id: 0,
                    lifecycle_id: String::new(),
                    seat: String::new(),
                    seat_generation: 0,
                    stage: "reserved".into(),
                }),
            }),
            expected_started_session(&pam_request),
            true,
            conversation,
            attempt_id,
            Some(cancel),
            Some(reservation),
        )
        .map(|(session, _)| session)
    }

    #[cfg(any(test, feature = "integration-test-control"))]
    pub fn start_pam_session_for_test(
        &self,
        request: SessionRequest,
        launch_plan: crate::SessionExecPlan,
        pam_service: String,
        password: WorkerSecret,
    ) -> Result<(StartedSession, RuntimeSessionId), SessionError> {
        self.start_worker(
            WorkerRequest::PamSession(crate::WorkerPamSessionRequest { probe_rendezvous: None, expected_verity: None,
                request: request.clone(),
                connection: Some(crate::LoginRequestBinding {
                    connection_id: "test-fixture-connection".into(),
                    connection_epoch: 1,
                    request_id: 1,
                    seat: "test-fixture-seat".into(),
                }),
                launch_plan: Box::new(launch_plan),
                expected_launch_mode: crate::SessionExecPlanMode::Traditional,
                pam_service,
                password,
                session_child_path: Box::new(self.session_child_path.clone()),
                session_probe_path: Box::new(self.session_probe_path.clone()),
                control_path: Box::new(PathBuf::new()),
                worker_id: String::new(),
                launcher_pid: 0,
                transaction: Box::new(crate::WorkerTransactionIdentity {
                    transaction_id: String::new(),
                    admission_attempt_id: 0,
                    lifecycle_id: String::new(),
                    seat: String::new(),
                    seat_generation: 0,
                    stage: "reserved".into(),
                }),
            }),
            expected_started_session(&request),
            true,
        )
    }
}
