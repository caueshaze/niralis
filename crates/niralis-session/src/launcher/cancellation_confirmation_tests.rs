#[cfg(test)]
mod cancellation_confirmation_tests {
    use super::*;
    #[test]
    fn explicit_ack_confirms_rollback() {
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(())).unwrap();
        assert_eq!(
            await_cancel_admission_confirmation(rx, Duration::from_secs(1)),
            crate::RecoveryOutcome::Completed
        );
    }
    #[test]
    fn explicit_error_is_failed_and_disconnect_or_timeout_are_indeterminate() {
        let (tx, rx) = mpsc::channel();
        tx.send(Err(SessionError::WorkerIoFailed)).unwrap();
        assert_eq!(
            await_cancel_admission_confirmation(rx, Duration::from_secs(1)),
            crate::RecoveryOutcome::Failed
        );
        let (tx, rx) = mpsc::channel();
        drop(tx);
        assert_eq!(
            await_cancel_admission_confirmation(rx, Duration::from_secs(1)),
            crate::RecoveryOutcome::Indeterminate
        );
        let (_tx, rx) = mpsc::channel();
        assert_eq!(
            await_cancel_admission_confirmation(rx, Duration::ZERO),
            crate::RecoveryOutcome::Indeterminate
        );
    }
}
