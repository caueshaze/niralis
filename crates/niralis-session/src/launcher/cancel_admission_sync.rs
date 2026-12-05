pub(super) enum SupervisorCallOutcome<T> {
    Completed(T),
    Failed(SessionError),
    Indeterminate,
}

impl WorkerSupervisor {
    fn cancel_admission_sync(
        &self,
        lease: supervisor_loop::admission::AdmissionRollbackLease,
    ) -> crate::RecoveryOutcome {
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::CancelAdmissionSync { lease, result })
            .is_err()
        {
            return crate::RecoveryOutcome::Indeterminate;
        }
        await_cancel_admission_confirmation(receiver, Duration::from_secs(7))
    }

    pub(super) fn reserve_seat_outcome(
        &self,
        seat: &str,
        lifecycle_id: &str,
        capability_attempt: bool,
    ) -> SupervisorCallOutcome<supervisor_loop::admission::AdmissionLease> {
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::ReserveSeat {
                capability_attempt,
                seat: seat.to_owned(),
                lifecycle_id: lifecycle_id.to_owned(),
                result,
            })
            .is_err()
        {
            return SupervisorCallOutcome::Failed(SessionError::WorkerIoFailed);
        }
        match receiver.recv_timeout(Duration::from_secs(7)) {
            Ok(Ok(transfer)) => match transfer.lock() {
                Ok(mut slot) => match slot.take() {
                    Some(lease) => SupervisorCallOutcome::Completed(lease),
                    None => SupervisorCallOutcome::Indeterminate,
                },
                Err(_) => SupervisorCallOutcome::Indeterminate,
            },
            Ok(Err(supervisor_loop::ReserveFailure::NoEffects(error))) => {
                SupervisorCallOutcome::Failed(error)
            }
            Ok(Err(supervisor_loop::ReserveFailure::Indeterminate)) | Err(_) => {
                SupervisorCallOutcome::Indeterminate
            }
        }
    }

    fn begin_pending_outcome(
        &self,
        lease: supervisor_loop::admission::AdmissionLease,
        worker_pid: u32,
        launcher_pid: u32,
        session: StartedSession,
        child: Arc<Mutex<Child>>,
    ) -> Result<
        supervisor_loop::admission::PendingLifecycleLease,
        Option<(SessionError, crate::RecoveryOutcome)>,
    > {
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::BeginPending {
                lease,
                worker_pid,
                launcher_pid,
                session,
                child,
                result,
            })
            .is_err()
        {
            return Err(None);
        }
        await_pending_confirmation(receiver, Duration::from_secs(7))
    }

    fn abort_pending_outcome(
        &self,
        lease: supervisor_loop::admission::PendingLifecycleLease,
        expected_clean: bool,
        worker_exit_status: Option<ExitStatus>,
    ) -> (crate::RecoveryOutcome, Result<(), SessionError>) {
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::AbortPending {
                lease,
                expected_clean,
                worker_exit_status,
                result,
            })
            .is_err()
        {
            return (
                crate::RecoveryOutcome::Indeterminate,
                Err(SessionError::WorkerRecoveryIncomplete),
            );
        }
        match receiver.recv_timeout(Duration::from_secs(7)) {
            Ok(Ok(())) => (crate::RecoveryOutcome::Completed, Ok(())),
            Ok(Err(error)) => (crate::RecoveryOutcome::Failed, Err(error)),
            Err(_) => (
                crate::RecoveryOutcome::Indeterminate,
                Err(SessionError::WorkerRecoveryIncomplete),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn register_outcome(
        &self,
        capability_unconfirmed: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_drop_reply: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_mismatch_registration: bool,
        admission_transaction: login_transaction::PendingLaunchTransaction,
        child: Arc<Mutex<Child>>,
        supervisor_channel: UnixStream,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_supervisor_transport: Option<
            worker_attempt::FixtureSupervisorTransportHandle,
        >,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_inherited_supervisor_control: bool,
        session: StartedSession,
        session_pid: u32,
        session_pgid: u32,
        worker_id: String,
        logind_session_id: crate::LogindSessionId,
        payload_scope: crate::PayloadScopeIdentity,
        registration_nonce: String,
        control_path: PathBuf,
        control_dir: TempDir,
    ) -> SupervisorCallOutcome<RuntimeSessionId> {
        let exited = child
            .lock()
            .map_err(|_| SessionError::WorkerIoFailed)
            .and_then(|mut c| c.try_wait().map_err(|_| SessionError::WorkerIoFailed));
        match exited {
            Ok(Some(_)) => {
                return SupervisorCallOutcome::Failed(SessionError::WorkerExitedAfterStart)
            }
            Ok(None) => {}
            Err(err) => return SupervisorCallOutcome::Failed(err),
        }
        let runtime_id = RuntimeSessionId::new(worker_id.clone());
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::Register {
                capability_unconfirmed,
                #[cfg(feature = "supervisor-test-fixtures")]
                fixture_drop_reply,
                #[cfg(feature = "supervisor-test-fixtures")]
                fixture_mismatch_registration,
                admission_transaction: Box::new(admission_transaction),
                runtime_id: runtime_id.clone(),
                supervisor_channel,
                #[cfg(any(
                    test,
                    feature = "integration-test-control",
                    feature = "supervisor-test-fixtures"
                ))]
                fixture_supervisor_transport,
                #[cfg(any(
                    test,
                    feature = "integration-test-control",
                    feature = "supervisor-test-fixtures"
                ))]
                fixture_inherited_supervisor_control,
                session,
                session_pid,
                session_pgid,
                worker_id,
                logind_session_id,
                payload_scope,
                registration_nonce,
                control_path,
                control_dir,
                control_sender: self.sender.clone(),
                result,
            })
            .is_err()
        {
            return SupervisorCallOutcome::Indeterminate;
        }
        match classify_supervisor_reply(receiver, Duration::from_secs(7)) {
            SupervisorCallOutcome::Completed(()) => SupervisorCallOutcome::Completed(runtime_id),
            SupervisorCallOutcome::Failed(err) => SupervisorCallOutcome::Failed(err),
            SupervisorCallOutcome::Indeterminate => SupervisorCallOutcome::Indeterminate,
        }
    }
}

include!("cancel_sync_layout.rs");
