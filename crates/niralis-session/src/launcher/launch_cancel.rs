#[cfg(any(test, feature = "supervisor-test-fixtures"))]
type CancelHookSlot = Mutex<Option<Box<dyn FnOnce() + Send>>>;

#[cfg(any(test, feature = "supervisor-test-fixtures"))]
#[derive(Default)]
struct LauncherCancelTestHooks {
    #[cfg(test)]
    reserve_in_flight: CancelHookSlot,
    #[cfg(test)]
    post_reserve: CancelHookSlot,
    pre_commit: CancelHookSlot,
    #[cfg(feature = "supervisor-test-fixtures")]
    post_registration: CancelHookSlot,
    #[cfg(feature = "supervisor-test-fixtures")]
    post_transfer: CancelHookSlot,
}

#[cfg(any(test, feature = "supervisor-test-fixtures"))]
impl std::fmt::Debug for LauncherCancelTestHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LauncherCancelTestHooks").finish()
    }
}

#[cfg(any(test, feature = "supervisor-test-fixtures"))]
fn fire_cancel_hook(slot: &CancelHookSlot) {
    let hook = slot.lock().ok().and_then(|mut s| s.take());
    if let Some(hook) = hook {
        hook();
    }
}

fn validate_and_prepare_attempt_cancel(
    active_attempts: &Arc<crate::attempt_cancel::ActiveAttemptRegistry>,
    request: &WorkerRequest,
    attempt_id_hint: u64,
    external: Option<crate::AttemptCancelState>,
) -> Result<
    (
        crate::AttemptCancelState,
        Option<crate::attempt_cancel::ActiveAttemptRegistrationGuard>,
    ),
    SessionError,
> {
    let binding = match request {
        WorkerRequest::PamSession(pam) => pam.connection.as_ref(),
        WorkerRequest::PrepareSession { .. } => None,
    };
    let state = match external {
        Some(ext) => {
            let identity = ext.identity();
            if attempt_id_hint != 0 && attempt_id_hint != identity.attempt_id {
                let _ = ext.fail_without_cancel(crate::RecoveryOutcome::Failed);
                return Err(SessionError::WorkerProtocolFailed);
            }
            if matches!(request, WorkerRequest::PamSession(_)) {
                let Some(binding) = binding else {
                    let _ = ext.fail_without_cancel(crate::RecoveryOutcome::Failed);
                    return Err(SessionError::WorkerProtocolFailed);
                };
                if binding.request_id != identity.request_id
                    || binding.connection_id.is_empty()
                    || binding.connection_epoch == 0
                    || binding.seat.is_empty()
                {
                    let _ = ext.fail_without_cancel(crate::RecoveryOutcome::Failed);
                    return Err(SessionError::WorkerProtocolFailed);
                }
            }
            if ext.ensure_pre_admission().is_err() {
                return Err(
                    if ext.phase() == crate::AttemptCancelPhase::RecoveryCompleted {
                        SessionError::LoginCancelled
                    } else {
                        SessionError::WorkerProtocolFailed
                    },
                );
            }
            ext
        }
        None => {
            let req_id = binding.map(|b| b.request_id).unwrap_or(1).max(1);
            let att_id = attempt_id_hint.max(1);
            let identity = crate::AttemptCancelIdentity::new(req_id, att_id)
                .map_err(|_| SessionError::WorkerProtocolFailed)?;
            let (state, _handle) = crate::AttemptCancelState::new(identity);
            state
        }
    };
    let guard = if let Some(binding) = binding {
        match active_attempts.register(binding, state.handle()) {
            Ok(guard) => Some(guard),
            Err(error) => {
                let _ = state.fail_without_cancel(crate::RecoveryOutcome::Failed);
                return Err(error);
            }
        }
    } else {
        None
    };
    Ok((state, guard))
}

fn map_cancel_recovery_error(outcome: crate::RecoveryOutcome) -> SessionError {
    match outcome {
        crate::RecoveryOutcome::Completed => SessionError::LoginCancelled,
        crate::RecoveryOutcome::Failed | crate::RecoveryOutcome::Indeterminate => {
            SessionError::WorkerRecoveryIncomplete
        }
    }
}

fn rollback_reserved_seat(
    seat_reservation: &mut Option<(SeatReservationGuard,)>,
    cancel: &crate::AttemptCancelState,
    cancelled: bool,
) -> crate::RecoveryOutcome {
    let outcome = if let Some((mut guard,)) = seat_reservation.take() {
        guard.cancel_sync()
    } else {
        crate::RecoveryOutcome::Failed
    };
    if cancelled {
        let _ = cancel.begin_recovery();
        let _ = cancel.confirm_recovery(outcome);
    } else {
        let _ = cancel.fail_without_cancel(outcome);
    }
    outcome
}

fn rollback_pending_guard(
    pending_guard: &mut Option<PendingSupervisorGuard>,
    cancel: &crate::AttemptCancelState,
    cancelled: bool,
) -> (crate::RecoveryOutcome, Result<(), SessionError>) {
    let (outcome, result) = if let Some(guard) = pending_guard.take() {
        guard.complete_with_outcome()
    } else {
        (
            crate::RecoveryOutcome::Failed,
            Err(SessionError::WorkerProtocolFailed),
        )
    };
    if cancelled {
        let _ = cancel.begin_recovery();
        let _ = cancel.confirm_recovery(outcome);
    } else {
        let _ = cancel.fail_without_cancel(outcome);
    }
    (outcome, result)
}

fn kill_and_finish_attempt(attempt: &mut WorkerAttempt) {
    attempt.kill_and_reap();
    attempt.finish();
}

/// A sent FD cannot be released by reaping only the worker. Unconfirmed
/// direct-probe transfers remain in the supervisor's retention set.
fn finish_capability_or_retain(
    attempt: &mut WorkerAttempt,
    pending_guard: &mut Option<PendingSupervisorGuard>,
    owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
    cancel: &crate::AttemptCancelState,
) -> Result<(), SessionError> {
    kill_and_finish_attempt(attempt);
    let lease = pending_guard.as_mut().and_then(|guard| guard.pending_lease_mut());
    supervisor_loop::owned_disposal::rollback_owned_capture_if_unconfirmed(owned_capture, lease, cancel);
    if !cancel.remote_executable_unconfirmed() {
        return Ok(());
    }
    let worker = attempt.detach_unconfirmed();
    if let Some(guard) = pending_guard.take() {
        guard.retain_unconfirmed(worker, cancel.clone());
    }
    let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Indeterminate);
    Err(SessionError::WorkerRecoveryIncomplete)
}

fn abort_attempt_and_rollback_pending(
    attempt: &mut WorkerAttempt,
    pending_guard: &mut Option<PendingSupervisorGuard>,
    owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
    cancel: &crate::AttemptCancelState,
    cancelled: bool,
) -> (crate::RecoveryOutcome, Result<(), SessionError>) {
    if finish_capability_or_retain(attempt, pending_guard, owned_capture, cancel).is_err() {
        return (
            crate::RecoveryOutcome::Indeterminate,
            Err(SessionError::WorkerRecoveryIncomplete),
        );
    }
    if pending_guard.is_some() {
        rollback_pending_guard(pending_guard, cancel, cancelled)
    } else if cancelled {
        let _ = cancel.begin_recovery();
        let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
        (
            crate::RecoveryOutcome::Completed,
            Err(SessionError::LoginCancelled),
        )
    } else {
        let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
        (
            crate::RecoveryOutcome::Failed,
            Err(SessionError::WorkerIoFailed),
        )
    }
}

fn abort_spawned_reserved_attempt(
    attempt: &mut WorkerAttempt,
    seat_reservation: &mut Option<(SeatReservationGuard,)>,
    cancel: &crate::AttemptCancelState,
    cancelled: bool,
) -> SessionError {
    kill_and_finish_attempt(attempt);
    let outcome = rollback_reserved_seat(seat_reservation, cancel, cancelled);
    map_cancel_recovery_error(outcome)
}

fn abort_non_started_attempt(
    attempt: &mut WorkerAttempt,
    pending_guard: &mut Option<PendingSupervisorGuard>,
    owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
    cancel: &crate::AttemptCancelState,
) -> SessionError {
    if finish_capability_or_retain(attempt, pending_guard, owned_capture, cancel).is_err() {
        return SessionError::WorkerRecoveryIncomplete;
    }
    if pending_guard.is_some() {
        let (outcome, _) = rollback_pending_guard(pending_guard, cancel, true);
        map_cancel_recovery_error(outcome)
    } else {
        let _ = cancel.begin_recovery();
        let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
        SessionError::LoginCancelled
    }
}
