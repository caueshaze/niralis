struct PendingSupervisorGuard {
    supervisor: Arc<WorkerSupervisor>,
    transaction: Option<login_transaction::PendingLaunchTransaction>,
    expected_clean: bool,
    worker_exit_status: Option<ExitStatus>,
}

struct SeatReservationGuard {
    supervisor: Arc<WorkerSupervisor>,
    lease: Option<supervisor_loop::admission::AdmissionLease>,
}

impl SeatReservationGuard {
    fn cancel_sync(&mut self) -> crate::RecoveryOutcome {
        match self.lease.take() {
            Some(lease) => self.supervisor.cancel_admission_sync(
                supervisor_loop::admission::AdmissionRollbackLease::Reserved(lease),
            ),
            None => crate::RecoveryOutcome::Failed,
        }
    }
    fn consume(&mut self) {
        self.lease = None;
    }
}

impl Drop for SeatReservationGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            self.supervisor.cancel_admission(
                supervisor_loop::admission::AdmissionRollbackLease::Reserved(lease),
            );
        }
    }
}

impl Drop for PendingSupervisorGuard {
    fn drop(&mut self) {
        if let Some(mut transaction) = self.transaction.take() {
            transaction.consume_failed_conversation();
            let Ok(lease) = transaction.pending_lease() else {
                return;
            };
            let _ = self.supervisor.abort_pending_outcome(
                lease,
                self.expected_clean,
                self.worker_exit_status,
            );
        }
    }
}

impl PendingSupervisorGuard {
    fn consume_authenticated_conversation(&mut self) -> Result<(), SessionError> {
        self.transaction
            .as_mut()
            .expect("pending guard owns login transaction")
            .consume_authenticated_conversation()
    }

    fn mark_expected_clean(&mut self, status: ExitStatus) {
        self.expected_clean = true;
        self.worker_exit_status = Some(status);
    }

    fn complete_with_outcome(mut self) -> (crate::RecoveryOutcome, Result<(), SessionError>) {
        if let Some(mut transaction) = self.transaction.take() {
            transaction.consume_failed_conversation();
            let lease = match transaction.pending_lease() {
                Ok(lease) => lease,
                Err(error) => return (crate::RecoveryOutcome::Failed, Err(error)),
            };
            return self.supervisor.abort_pending_outcome(
                lease,
                self.expected_clean,
                self.worker_exit_status,
            );
        }
        (crate::RecoveryOutcome::Completed, Ok(()))
    }

    fn retain_unconfirmed(
        mut self,
        worker: crate::worker_attempt::RetainedCapabilityWorker,
        cancel: crate::AttemptCancelState,
    ) {
        if let Some(transaction) = self.transaction.take() {
            let mut retained = self
                .supervisor
                .retained_capability_cleanup
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            retained.push(RetainedCapabilityCleanup {
                _transaction: transaction,
                _worker: worker,
                _cancel: cancel,
            });
        }
    }

    fn take_transaction(&mut self) -> login_transaction::PendingLaunchTransaction {
        self.transaction
            .take()
            .expect("pending guard owns login transaction")
    }

    fn pending_lease_mut(&mut self) -> Option<&mut supervisor_loop::admission::PendingLifecycleLease> {
        self.transaction
            .as_mut()
            .and_then(|transaction| transaction.pending_lease_mut())
    }
}
