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

include!("cancel_admission_sync_p2.rs");
