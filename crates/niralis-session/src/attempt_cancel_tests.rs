#[cfg(test)]
mod tests {
    use crate::attempt_cancel::*;
    fn state() -> AttemptCancelState {
        let (s, _) = AttemptCancelState::new(AttemptCancelIdentity::new(1, 1).unwrap());
        s
    }
    #[test]
    fn cancel_commit_are_mutually_exclusive_and_terminal() {
        let s = state();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
        s.confirm_recovery(RecoveryOutcome::Completed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedTerminal);
    }
    #[test]
    fn commit_winner_rejects_cancel() {
        let s = state();
        s.authorize_commit().unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedCommitted);
    }
    #[test]
    fn accepted_and_in_flight_cancellation_cannot_commit() {
        let s = state();
        s.begin_operation(11).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
        s.complete_operation(11, false).unwrap();
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
    }
    #[test]
    fn in_flight_operation_remains_owned_until_completion() {
        let s = state();
        s.begin_operation(9).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.phase(), AttemptCancelPhase::CancelAccepted);
        s.complete_operation(9, true).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryInFlight);
        assert_eq!(s.confirm_recovery(RecoveryOutcome::Indeterminate), Ok(()));
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    }
    #[test]
    fn mismatch_reuse_and_repeated_requests_are_safe() {
        let s = state();
        s.begin_operation(3).unwrap();
        assert_eq!(
            s.complete_operation(4, true),
            Err(AttemptCancelError::IdentityMismatch)
        );
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.request_cancel(), CancellationRequest::AlreadyRequested);
        assert!(s.complete_operation(3, false).is_ok());
        assert_eq!(s.begin_operation(4), Err(AttemptCancelError::Terminal));
    }
    #[test]
    fn operation_without_effect_can_confirm_cancel() {
        let s = state();
        s.begin_operation(7).unwrap();
        s.request_cancel();
        s.complete_operation(7, false).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }
}
