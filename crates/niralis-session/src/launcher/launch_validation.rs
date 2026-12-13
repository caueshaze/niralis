#[allow(clippy::too_many_arguments)]
fn validate_started_response(
    writer_result: &Result<(), SessionError>,
    response_result: &Result<crate::WorkerEnvelope<WorkerResponse>, SessionError>,
    phase: &PendingLaunchPhase,
    attempt: &mut WorkerAttempt,
    expected: &StartedSession,
    worker_id: &str,
    requested_seat: &str,
    transaction_generation: u64,
    transaction_attempt_id: u64,
) -> Result<(u32, u32, crate::LogindSessionId, crate::PayloadScopeIdentity, String), SessionError> {
    writer_result.as_ref().map_err(|e| e.clone())?;
    let response = response_result.as_ref().map_err(|e| e.clone())?;
    match &response.message {
        WorkerResponse::Started {
            session,
            session_pid,
            session_pgid,
            fixture_version,
            worker_id: started_worker_id,
            logind_session_id,
            transaction,
        } if *session == *expected
            && matches!(fixture_version, 1..=7)
            && (started_worker_id.as_str() == worker_id || started_worker_id.is_empty())
            && session_pgid == session_pid
            && valid_transaction(
                transaction,
                worker_id,
                requested_seat,
                transaction_generation,
                transaction_attempt_id,
                "started",
            ) =>
        {
            let (payload_scope, registration_nonce) =
                if let PendingLaunchPhase::ScopeRegistered {
                    identity,
                    registration_nonce,
                } = phase
                {
                    debug!(
                        unit = %identity.unit_name,
                        nonce_len = registration_nonce.len(),
                        "promoting pre-Started payload scope registration"
                    );
                    if identity.logind_session_id != *logind_session_id {
                        return Err(SessionError::WorkerProtocolFailed);
                    }
                    (identity.clone(), registration_nonce.clone())
                } else {
                    return Err(SessionError::WorkerProtocolFailed);
                };
            if !attempt.is_alive()? {
                return Err(SessionError::WorkerExitedAfterStart);
            }
            Ok((
                *session_pid,
                *session_pgid,
                logind_session_id.clone(),
                payload_scope,
                registration_nonce,
            ))
        }
        _ => Err(SessionError::WorkerProtocolFailed),
    }
}

type StartedValidationBindings = (
    u32,
    u32,
    crate::LogindSessionId,
    crate::PayloadScopeIdentity,
    String,
);

#[allow(clippy::too_many_arguments)]
fn validate_started_or_abort(
    writer_result: &Result<(), SessionError>,
    response_result: &Result<crate::WorkerEnvelope<WorkerResponse>, SessionError>,
    phase: &PendingLaunchPhase,
    attempt: &mut WorkerAttempt,
    pending_guard: &mut Option<PendingSupervisorGuard>,
    owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
    cancel: &crate::AttemptCancelState,
    expected: &StartedSession,
    worker_id: &str,
    requested_seat: &str,
    transaction_generation: u64,
    transaction_attempt_id: u64,
) -> Result<Option<StartedValidationBindings>, SessionError> {
    let started_response = response_result
        .as_ref()
        .ok()
        .and_then(|response| match &response.message {
            WorkerResponse::Started { .. } => Some(()),
            _ => None,
        })
        .is_some();
    if !started_response {
        return Ok(None);
    }
    let pre_commit_validation = validate_started_response(
        writer_result,
        response_result,
        phase,
        attempt,
        expected,
        worker_id,
        requested_seat,
        transaction_generation,
        transaction_attempt_id,
    );
    match pre_commit_validation {
        Err(error) => {
            let cancelled = cancel.is_cancellation_requested();
            let (outcome, _) = abort_attempt_and_rollback_pending(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
                cancelled,
            );
            Err(if cancelled {
                map_cancel_recovery_error(outcome)
            } else if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                SessionError::WorkerRecoveryIncomplete
            } else {
                error
            })
        }
        Ok(tuple) => Ok(Some(tuple)),
    }
}
