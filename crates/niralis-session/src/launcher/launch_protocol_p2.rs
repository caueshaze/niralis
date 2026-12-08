#[allow(clippy::too_many_arguments)]
fn dispatch_probe_transfer_after_scope(
    attempt: &mut WorkerAttempt,
    supervisor: &WorkerSupervisor,
    owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
    pending_guard: &mut Option<PendingSupervisorGuard>,
    cancel: &crate::AttemptCancelState,
    seat: &str,
    worker_id: &str,
    worker_pid: u32,
    session_pid: u32,
    transaction_attempt_id: u64,
    scope_identity: &crate::PayloadScopeIdentity,
    registration_nonce: &str,
    deadline: Instant,
    allow_fixture_direct_probe: bool,
) -> Result<(), SessionError> {
    let revalidate = || {
        supervisor.revalidate_prepared_scope(
            seat,
            worker_id,
            (worker_pid, session_pid, transaction_attempt_id),
            scope_identity.clone(),
            registration_nonce.to_owned(),
        )
    };
    if let Some(owner) = owned_capture.as_mut() {
        let lease = pending_guard.as_mut().and_then(|g| g.pending_lease_mut());
        supervisor_loop::owned_disposal::transfer_owned_probe_after_scope(
            owner,
            lease,
            cancel,
            session_pid,
            scope_identity.expected_uid,
            allow_fixture_direct_probe,
            revalidate,
        )
    } else {
        attempt.gate_direct_probe_after_scope(
            session_pid,
            scope_identity.expected_uid,
            deadline,
            cancel,
            allow_fixture_direct_probe,
            revalidate,
        )
    }
}

fn valid_transaction(
    identity: &crate::WorkerTransactionIdentity,
    worker_id: &str,
    seat: &str,
    generation: u64,
    attempt_id: u64,
    stage: &str,
) -> bool {
    identity.transaction_id == worker_id
        && identity.lifecycle_id == worker_id
        && identity.admission_attempt_id == attempt_id
        && identity.seat == seat
        && identity.seat_generation == generation
        && identity.stage == stage
}
