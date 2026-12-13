impl WorkerSessionLauncher {
    #[allow(clippy::too_many_arguments)]
    fn register_pending_launch(
        &self,
        transaction: &mut Option<login_transaction::SessionPreparationPermit>,
        seat_reservation: &mut Option<(SeatReservationGuard,)>,
        attempt: &mut WorkerAttempt,
        owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
        cancel: &crate::AttemptCancelState,
        expected: &StartedSession,
        worker_pid: u32,
        requires_pending_lifecycle: bool,
    ) -> Result<Option<PendingSupervisorGuard>, SessionError> {
        Ok(if requires_pending_lifecycle {
            let pending_op = crate::next_cancel_operation_id();
            if cancel.begin_operation(pending_op).is_err() {
                if let Some(prepared) = transaction.take() {
                    if let Ok((_, lease)) = prepared.take_admission_lease() {
                        assign_seat_reservation_lease(seat_reservation, lease);
                    }
                }
                return Err(abort_spawned_reserved_attempt(
                    attempt,
                    seat_reservation,
                    cancel,
                    true,
                ));
            }
            let (prepared, lease) = match transaction
                .take()
                .expect("PAM launch transaction")
                .take_admission_lease()
            {
                Ok(pair) => pair,
                Err(error) => {
                    let _ = cancel.complete_operation(pending_op, false);
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        attempt,
                        seat_reservation,
                        cancel,
                        cancelled,
                    );
                    return Err(if cancelled { cancel_err } else { error });
                }
            };
            let pending_lease = match self.supervisor.begin_pending_outcome(
                lease,
                worker_pid,
                std::process::id(),
                expected.clone(),
                attempt.shared_child(),
            ) {
                Ok(pending_lease) => pending_lease,
                Err(Some((error, rollback))) => {
                    seat_reservation
                        .as_mut()
                        .expect("PAM launch seat reservation")
                        .0
                        .consume();
                    let _ = cancel.complete_operation(pending_op, false);
                    kill_and_finish_attempt(attempt);
                    if cancel.is_cancellation_requested() {
                        let _ = cancel.confirm_recovery(rollback);
                        return Err(map_cancel_recovery_error(rollback));
                    }
                    let _ = cancel.fail_without_cancel(rollback);
                    return Err(if rollback == crate::RecoveryOutcome::Completed {
                        error
                    } else {
                        SessionError::WorkerRecoveryIncomplete
                    });
                }
                Err(None) => {
                    seat_reservation
                        .as_mut()
                        .expect("PAM launch seat reservation")
                        .0
                        .consume();
                    kill_and_finish_attempt(attempt);
                    let _ = cancel.fail_operation_indeterminate(pending_op);
                    return Err(SessionError::WorkerRecoveryIncomplete);
                }
            };
            seat_reservation
                .as_mut()
                .expect("PAM launch seat reservation")
                .0
                .consume();
            let mut guard = Some(PendingSupervisorGuard {
                supervisor: self.supervisor.clone(),
                transaction: Some(prepared.pending(pending_lease)),
                expected_clean: false,
                worker_exit_status: None,
            });
            if cancel.complete_operation(pending_op, true).is_err()
                || cancel.is_cancellation_requested()
            {
                return Err(abort_non_started_attempt(
                    attempt,
                    &mut guard,
                    owned_capture,
                    cancel,
                ));
            }
            guard
        } else {
            None
        })
    }
}
