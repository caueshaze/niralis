//! Candidate bridge into the existing sole arbiter and durable consumer.
//! The operational profile gate does not call it before deployment validation.
use super::admission::AdmissionLease;
use crate::i1c_owner::OwnedCapture;
use crate::{AttemptCancelState, SessionError};

#[allow(dead_code)]
pub(in crate::launcher) fn transfer_owned_capture(
    owner: &mut OwnedCapture,
    lease: &mut AdmissionLease,
    state: &AttemptCancelState,
    probe_pid: u32,
    probe_uid: u32,
) -> Result<(), SessionError> {
    owner
        .transfer(state, probe_pid, probe_uid, |binding| {
            lease
                .mark_direct_transfer_possible(state.identity(), binding)
                .map_err(std::io::Error::other)
        })
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)
}

#[allow(dead_code)]
pub(in crate::launcher) fn persist_owned_rollback(
    owner: OwnedCapture,
    lease: &mut AdmissionLease,
    state: &AttemptCancelState,
) -> Result<(), SessionError> {
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: lease.seat().into(),
        lifecycle: lease.lifecycle_id().into(),
        attempt: lease.attempt_id(),
        generation: lease
            .generation()
            .checked_sub(1)
            .ok_or(SessionError::WorkerRecoveryIncomplete)?,
    };
    let proof = owner
        .rollback(state, scope)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    // Persist first. An fsync/authority failure leaves uncertainty and the seat.
    lease.persist_direct_disposal_proof(&proof)?;
    state
        .complete_direct_disposal(proof)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)
}

#[allow(dead_code)]
pub(in crate::launcher) fn capture_owned_after_intent(
    lease: &mut AdmissionLease,
    executable: &std::path::Path,
    prepared: niralis_discovery::PreparedSessionLaunch,
    binding: [u8; 32],
) -> Result<OwnedCapture, SessionError> {
    lease.record_profile_capture_intent()?;
    OwnedCapture::spawn(executable, prepared, binding)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)
}
