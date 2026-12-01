impl WorkerSupervisor {
    // P1 exposes the synchronous primitive; backend wiring is intentionally deferred to P2.
    #[allow(dead_code)]
    fn cancel_admission_sync(
        &self,
        lease: supervisor_loop::admission::AdmissionRollbackLease,
    ) -> crate::RecoveryOutcome {
        let (result, receiver) = mpsc::channel();
        if self.sender.send(WorkerSupervisorMessage::CancelAdmissionSync { lease, result }).is_err() {
            return crate::RecoveryOutcome::Indeterminate;
        }
        await_cancel_admission_confirmation(receiver, Duration::from_secs(7))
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
