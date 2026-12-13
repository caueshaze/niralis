fn assign_seat_reservation_lease(
    seat_reservation: &mut Option<(SeatReservationGuard,)>,
    lease: supervisor_loop::admission::AdmissionLease,
) {
    seat_reservation
        .as_mut()
        .expect("PAM launch seat reservation")
        .0
        .lease = Some(lease);
}

type PendingResponseBindings = (
    Result<(), SessionError>,
    Result<crate::WorkerEnvelope<WorkerResponse>, SessionError>,
    PendingLaunchPhase,
);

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

    #[allow(clippy::too_many_arguments)]
    fn await_pending_response(
        &self,
        attempt: &mut WorkerAttempt,
        pending_guard: &mut Option<PendingSupervisorGuard>,
        owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
        cancel: &crate::AttemptCancelState,
        deadline: Instant,
        worker_id: &str,
        worker_pid: u32,
        requested_seat: &str,
        transaction_generation: u64,
        transaction_attempt_id: u64,
        conversation: &mut Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        requires_profile_capability: bool,
        allow_fixture_direct_probe: bool,
    ) -> Result<PendingResponseBindings, SessionError> {
        if cancel.is_cancellation_requested() {
            return Err(abort_non_started_attempt(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
            ));
        }
        let writer_result = attempt.wait_writer(deadline);
        if cancel.is_cancellation_requested() {
            return Err(abort_non_started_attempt(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
            ));
        }
        if requires_profile_capability && !allow_fixture_direct_probe && owned_capture.is_none() {
            // Unowned profile execution stays fail-closed here: abort the
            // unstarted attempt cleanly and roll back without sending an FD.
            drop(owned_capture.take());
            let cancelled = cancel.is_cancellation_requested();
            let (outcome, recovery) = abort_attempt_and_rollback_pending(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
                cancelled,
            );
            if outcome != crate::RecoveryOutcome::Completed || recovery.is_err() {
                return Err(SessionError::WorkerRecoveryIncomplete);
            }
            return Err(if writer_result.is_err() {
                SessionError::WorkerIoFailed
            } else {
                SessionError::WorkerRecoveryIncomplete
            });
        }
        let (response_result, phase) = match self.wait_launch_response(
            attempt,
            deadline,
            worker_id.to_owned(),
            worker_pid,
            requested_seat,
            transaction_generation,
            transaction_attempt_id,
            conversation.take(),
            cancel,
            allow_fixture_direct_probe,
            owned_capture,
            pending_guard,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                let cancelled = cancel.is_cancellation_requested()
                    || matches!(error, SessionError::LoginCancelled);
                let pending_was_some = pending_guard.is_some();
                let (outcome, recovery) = abort_attempt_and_rollback_pending(
                    attempt,
                    pending_guard,
                    owned_capture,
                    cancel,
                    cancelled,
                );
                if pending_was_some {
                    return Err(if cancelled {
                        map_cancel_recovery_error(outcome)
                    } else if recovery.is_err()
                        || matches!(outcome, crate::RecoveryOutcome::Indeterminate)
                    {
                        SessionError::WorkerRecoveryIncomplete
                    } else {
                        error
                    });
                }
                return Err(error);
            }
        };
        Ok((writer_result, response_result, phase))
    }
}
