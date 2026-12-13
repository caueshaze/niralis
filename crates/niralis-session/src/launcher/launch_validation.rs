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
