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

fn classify_supervisor_reply<T>(
    receiver: mpsc::Receiver<Result<T, SessionError>>,
    timeout: Duration,
) -> SupervisorCallOutcome<T> {
    match receiver.recv_timeout(timeout) {
        Ok(Ok(value)) => SupervisorCallOutcome::Completed(value),
        Ok(Err(error)) => SupervisorCallOutcome::Failed(error),
        Err(_) => SupervisorCallOutcome::Indeterminate,
    }
}

fn await_pending_confirmation(
    receiver: mpsc::Receiver<
        Result<supervisor_loop::PendingTransfer, (SessionError, crate::RecoveryOutcome)>,
    >,
    timeout: Duration,
) -> Result<
    supervisor_loop::admission::PendingLifecycleLease,
    Option<(SessionError, crate::RecoveryOutcome)>,
> {
    match receiver.recv_timeout(timeout) {
        Ok(Ok(transfer)) => transfer
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .ok_or(None),
        Ok(Err(failure)) => Err(Some(failure)),
        Err(_) => Err(None),
    }
}

fn await_cancel_admission_confirmation(
    receiver: mpsc::Receiver<Result<(), SessionError>>,
    timeout: Duration,
) -> crate::RecoveryOutcome {
    match receiver.recv_timeout(timeout) {
        Ok(Ok(())) => crate::RecoveryOutcome::Completed,
        Ok(Err(_)) => crate::RecoveryOutcome::Failed,
        Err(_) => crate::RecoveryOutcome::Indeterminate,
    }
}

#[cfg(test)]
include!("cancellation_confirmation_tests.rs");

impl WorkerSupervisor {
    // Only the profile capability cleanup uses this tracked protocol. Results
    // live in the supervisor process and are not proof across a restart.
    fn tracked_capability_abort(&self, lease: supervisor_loop::admission::PendingLifecycleLease) {
        let identity = lease.cleanup_identity();
        let (result, receiver) = mpsc::channel();
        let sent = match self
            .sender
            .send(WorkerSupervisorMessage::AbortPendingTracked { lease, result })
        {
            Ok(()) => true,
            Err(error) => {
                if let WorkerSupervisorMessage::AbortPendingTracked { lease, .. } = error.0 {
                    self.unsent_cleanup_authorities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(lease);
                }
                false
            }
        };
        let completed = sent && matches!(receiver.recv_timeout(Duration::from_secs(7)), Ok(Ok(())));
        if !completed {
            let mut unresolved = self
                .unresolved_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !unresolved.contains(&identity) {
                unresolved.push(identity);
            }
        }
    }

    fn retry_unresolved_cleanup(&self) {
        let pending = {
            let mut unresolved = self
                .unresolved_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *unresolved)
        };
        let mut remaining = Vec::new();
        for identity in pending {
            let (result, receiver) = mpsc::channel();
            let sent = self
                .sender
                .send(WorkerSupervisorMessage::QueryPendingCleanup {
                    identity: identity.clone(),
                    resume: true,
                    result,
                })
                .is_ok();
            let completed = sent
                && matches!(
                    receiver.recv_timeout(Duration::from_secs(7)),
                    Ok(Some(Ok(())))
                );
            if !completed {
                remaining.push(identity);
            }
        }
        self.unresolved_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(remaining);
    }

    /// Reconcile previously uncertain outcomes before retrying newly reaped
    /// pre-PAM workers. No consumed rollback lease is sent twice.
    fn retry_retained_capability_cleanup(&self) {
        self.retry_unresolved_cleanup();
        let entries = {
            let mut retained = self
                .retained_capability_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *retained)
        };
        let mut still_retained = Vec::new();
        for mut entry in entries {
            let proof = match entry.worker.retry_reap() {
                Ok(proof) => proof,
                Err(_) => {
                    still_retained.push(entry);
                    continue;
                }
            };
            if entry.cancel.accept_capability_reap(proof).is_err() {
                still_retained.push(entry);
                continue;
            }
            entry.transaction.consume_failed_conversation();
            if let Ok(lease) = entry.transaction.pending_lease() {
                // The identity remains queryable if the reply is lost; a
                // missing result is never interpreted as successful cleanup.
                self.tracked_capability_abort(lease);
            }
        }
        self.retained_capability_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(still_retained);
    }
}
