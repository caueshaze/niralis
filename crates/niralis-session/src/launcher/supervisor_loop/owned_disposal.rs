//! Candidate bridge into the existing sole arbiter and durable consumer.
//! The operational profile gate does not call it before deployment validation.
use super::admission::{AdmissionLease, PendingLifecycleLease};
use crate::attempt_cancel::DirectCapabilityDisposalProof;
use crate::i1c_owner::OwnedCapture;
use crate::launcher::CapabilityDisposalBinding;
use crate::{AttemptCancelIdentity, AttemptCancelState, SessionError};

pub(in crate::launcher) trait OwnedDisposalLease {
    fn seat(&self) -> &str;
    fn lifecycle_id(&self) -> &str;
    fn generation(&self) -> u64;
    fn mark_direct_transfer_possible(
        &mut self,
        attempt: AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError>;
    fn persist_direct_disposal_proof(
        &mut self,
        proof: &DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError>;
}

impl OwnedDisposalLease for AdmissionLease {
    fn seat(&self) -> &str {
        AdmissionLease::seat(self)
    }
    fn lifecycle_id(&self) -> &str {
        AdmissionLease::lifecycle_id(self)
    }
    fn generation(&self) -> u64 {
        AdmissionLease::generation(self)
    }
    fn mark_direct_transfer_possible(
        &mut self,
        attempt: AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError> {
        AdmissionLease::mark_direct_transfer_possible(self, attempt, transfer)
    }
    fn persist_direct_disposal_proof(
        &mut self,
        proof: &DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError> {
        AdmissionLease::persist_direct_disposal_proof(self, proof)
    }
}

impl OwnedDisposalLease for PendingLifecycleLease {
    fn seat(&self) -> &str {
        PendingLifecycleLease::seat(self)
    }
    fn lifecycle_id(&self) -> &str {
        PendingLifecycleLease::lifecycle_id(self)
    }
    fn generation(&self) -> u64 {
        PendingLifecycleLease::generation(self)
    }
    fn mark_direct_transfer_possible(
        &mut self,
        attempt: AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError> {
        PendingLifecycleLease::mark_direct_transfer_possible(self, attempt, transfer)
    }
    fn persist_direct_disposal_proof(
        &mut self,
        proof: &DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError> {
        PendingLifecycleLease::persist_direct_disposal_proof(self, proof)
    }
}

pub(in crate::launcher) fn transfer_owned_capture<L: OwnedDisposalLease>(
    owner: &mut OwnedCapture,
    lease: &mut L,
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

pub(in crate::launcher) fn persist_owned_rollback<L: OwnedDisposalLease>(
    owner: OwnedCapture,
    lease: &mut L,
    state: &AttemptCancelState,
) -> Result<(), SessionError> {
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: lease.seat().into(),
        lifecycle: lease.lifecycle_id().into(),
        attempt: state.identity().attempt_id,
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

pub(in crate::launcher) fn rollback_owned_capture_if_unconfirmed(
    owned_capture: &mut Option<OwnedCapture>,
    lease: Option<&mut PendingLifecycleLease>,
    cancel: &AttemptCancelState,
) {
    if let Some(owner) = owned_capture.take() {
        if cancel.remote_executable_unconfirmed() && owner.has_started_transfer() {
            if let Some(lease) = lease {
                let _ = persist_owned_rollback(owner, lease, cancel);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::launcher) fn transfer_owned_probe_after_scope(
    owner: &mut OwnedCapture,
    lease: Option<&mut PendingLifecycleLease>,
    cancel: &AttemptCancelState,
    session_pid: u32,
    expected_uid: u32,
    allow_fixture_direct_probe: bool,
    revalidate: impl FnOnce() -> Result<(), SessionError>,
) -> Result<(), SessionError> {
    crate::worker_attempt::verify_probe_preconditions_for_transfer(
        session_pid,
        expected_uid,
        allow_fixture_direct_probe,
        revalidate,
    )?;
    let lease = lease.ok_or(SessionError::WorkerRecoveryIncomplete)?;
    transfer_owned_capture(owner, lease, cancel, session_pid, expected_uid)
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
