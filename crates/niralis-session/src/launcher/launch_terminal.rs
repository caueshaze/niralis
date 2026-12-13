impl WorkerSessionLauncher {
    #[allow(clippy::too_many_arguments)]
    fn finish_non_started(
        &self,
        attempt: &mut WorkerAttempt,
        pending_guard: &mut Option<PendingSupervisorGuard>,
        owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
        cancel: &crate::AttemptCancelState,
        writer_result: Result<(), SessionError>,
        response_result: Result<crate::WorkerEnvelope<WorkerResponse>, SessionError>,
        deadline: Instant,
    ) -> Result<(crate::WorkerEnvelope<WorkerResponse>, std::process::ExitStatus), SessionError> {
        let cancelled_before_wait = cancel.is_cancellation_requested();
        let status_result = if !cancelled_before_wait && response_result.is_ok() {
            attempt.wait_child(deadline)
        } else {
            Ok(None)
        };
        let writer_failed = matches!(writer_result, Err(SessionError::WorkerIoFailed));
        let reader_failed = response_result.is_err();
        let status_failed = status_result.is_err();
        if cancelled_before_wait || writer_result.is_err() || reader_failed || status_failed {
            attempt.kill_and_reap();
        }
        attempt.finish();
        if cancelled_before_wait || cancel.is_cancellation_requested() {
            if pending_guard.is_some() {
                let (outcome, _) = abort_attempt_and_rollback_pending(
                    attempt,
                    pending_guard,
                    owned_capture,
                    cancel,
                    true,
                );
                return Err(map_cancel_recovery_error(outcome));
            }
            let _ = cancel.begin_recovery();
            let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
            return Err(SessionError::LoginCancelled);
        }

        if response_result.is_err() || status_result.is_err() {
            if pending_guard.is_some() {
                let (outcome, recovery) = abort_attempt_and_rollback_pending(
                    attempt,
                    pending_guard,
                    owned_capture,
                    cancel,
                    false,
                );
                return Err(
                    if recovery.is_ok() && !matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                        SessionError::WorkerDiedAndWasRecovered
                    } else {
                        SessionError::WorkerRecoveryIncomplete
                    },
                );
            }
            let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
            return Err(response_result
                .err()
                .or_else(|| status_result.err())
                .unwrap_or(SessionError::WorkerProtocolFailed));
        }
        if !writer_failed {
            if let Err(error) = writer_result {
                if pending_guard.is_some() {
                    let (outcome, recovery) = abort_attempt_and_rollback_pending(
                        attempt,
                        pending_guard,
                        owned_capture,
                        cancel,
                        false,
                    );
                    return Err(
                        if recovery.is_ok() && !matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                            error
                        } else {
                            SessionError::WorkerRecoveryIncomplete
                        },
                    );
                }
                let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                return Err(error);
            }
        }
        let response = response_result?;
        let status = status_result?.ok_or(SessionError::WorkerProtocolFailed)?;
        debug!(?status, "session worker exited");
        // A protocol-level failure response is not evidence that a previously
        // transferred descriptor and all queued copies have been discarded.
        if cancel.remote_executable_unconfirmed() {
            let _ = abort_attempt_and_rollback_pending(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
                cancel.is_cancellation_requested(),
            );
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        if let Some(guard) = pending_guard.as_mut() {
            guard.mark_expected_clean(status);
        }
        if cancel.is_cancellation_requested() {
            if pending_guard.is_some() {
                let (outcome, _) = rollback_pending_guard(pending_guard, cancel, true);
                return Err(map_cancel_recovery_error(outcome));
            }
            let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
            return Err(SessionError::LoginCancelled);
        }
        if pending_guard.is_some() {
            let (_, abort_res) = rollback_pending_guard(pending_guard, cancel, false);
            abort_res?;
        }
        Ok((response, status))
    }
}
