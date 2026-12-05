use super::admission::{AdmissionLease, AdmissionRollbackLease};
use super::*;

#[derive(Debug)]
pub(in crate::launcher) enum ReserveFailure {
    NoEffects(SessionError),
    Indeterminate,
}

pub(in crate::launcher) type PendingTransfer = Arc<Mutex<Option<admission::PendingLifecycleLease>>>;
pub(in crate::launcher) type ReservationTransfer = Arc<Mutex<Option<admission::AdmissionLease>>>;

impl SupervisorLoopState {
    /// Runs on the sole admission loop. It holds the non-clonable seat lease;
    /// a dropped response cannot release it. Replays are exact and idempotent.
    pub(super) fn reserve_profile_request(
        &mut self,
        binding: crate::profile_supervisor_candidate::AttemptBinding,
    ) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        if self
            .claimed_profile_requests
            .contains_key(&binding.lifecycle)
        {
            return Outcome::Unavailable;
        }
        if let Some((prior, outcome)) = self.profile_requests.get(&binding.lifecycle) {
            return if prior == &binding {
                *outcome
            } else {
                Outcome::Unavailable
            };
        }
        if binding.attempt == 0
            || binding.generation == 0
            || binding.lifecycle.is_empty()
            || self.admission.current_generation(&binding.seat) != Some(binding.generation)
        {
            return Outcome::Unavailable;
        }
        // No worker, including one whose caller timed out, may be in flight.
        // Hold the fence before mutating the ledger; failure refuses admission.
        let Ok(fence) = niralis_discovery::try_fence_profile_captures() else {
            return Outcome::Unavailable;
        };
        // Publish an indeterminate result before attempting any mutable work.
        self.profile_requests.insert(
            binding.lifecycle.clone(),
            (binding.clone(), Outcome::Indeterminate),
        );
        let outcome = match self.reserve_seat_bound(
            binding.seat.clone(),
            binding.lifecycle.clone(),
            true,
            Some(binding.clone()),
        ) {
            Ok(lease) => {
                self.retained_reservations
                    .push(AdmissionRollbackLease::Reserved(lease));
                Outcome::Reserved
            }
            Err(ReserveFailure::NoEffects(_)) => Outcome::Unavailable,
            Err(ReserveFailure::Indeterminate) => Outcome::Indeterminate,
        };
        if matches!(outcome, Outcome::Reserved | Outcome::Indeterminate) {
            self.profile_capture_fences
                .insert(binding.lifecycle.clone(), fence);
        } // proven no-effect failure drops the fence
        if let Some(entry) = self.profile_requests.get_mut(&binding.lifecycle) {
            entry.1 = outcome;
        }
        outcome
    }
    fn profile_lease_index(
        &self,
        binding: &crate::profile_supervisor_candidate::AttemptBinding,
    ) -> Option<usize> {
        self.retained_reservations.iter().position(|l| {
            matches!(l, AdmissionRollbackLease::Reserved(lease) if lease.lifecycle_id() == binding.lifecycle)
        })
    }
    fn profile_binding_is_reserved(
        &self,
        binding: &crate::profile_supervisor_candidate::AttemptBinding,
    ) -> bool {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        matches!(self.profile_requests.get(&binding.lifecycle), Some((prior, Outcome::Reserved)) if prior == binding)
    }
    /// Persist monotonic intent (reserved/0 -> capture_intent/1) and verify it
    /// on disk before the only ticket that can start a capture is issued.
    pub(super) fn authorize_profile_capture(
        &mut self,
        binding: &crate::profile_supervisor_candidate::AttemptBinding,
    ) -> Result<niralis_discovery::ProfileCaptureTicket, SessionError> {
        if !self.profile_binding_is_reserved(binding) {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let index = self
            .profile_lease_index(binding)
            .ok_or(SessionError::SessionSeatUnavailable)?;
        let fence = self
            .profile_capture_fences
            .get(&binding.lifecycle)
            .ok_or(SessionError::SessionSeatUnavailable)?;
        if !fence.is_untainted_pre_capture() {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        let AdmissionRollbackLease::Reserved(lease) = &mut self.retained_reservations[index] else {
            return Err(SessionError::SessionSeatUnavailable);
        };
        lease.record_profile_capture_intent()?;
        lease.verify_profile_stage_on_disk("capture_intent", 1)?;
        fence
            .authorize_attempt_capture()
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)
    }
    /// Free the seat only when the proof, the fence and the durable stage all
    /// agree; otherwise the lease, record and fence stay retained.
    pub(super) fn rollback_profile_request(
        &mut self,
        binding: &crate::profile_supervisor_candidate::AttemptBinding,
        proof: crate::profile_supervisor_candidate::ProfileRollbackDisposalProof,
        ticket: Option<niralis_discovery::ProfileCaptureTicket>,
    ) -> Result<(), SessionError> {
        use crate::profile_supervisor_candidate::ProfileRollbackDisposalProof as Proof;
        let retained = SessionError::WorkerRecoveryIncomplete;
        if !self.profile_binding_is_reserved(binding) || proof.attempt_id() != binding.attempt {
            return Err(retained);
        }
        let index = self
            .profile_lease_index(binding)
            .ok_or(SessionError::SessionSeatUnavailable)?;
        let fence = self
            .profile_capture_fences
            .get(&binding.lifecycle)
            .ok_or(SessionError::SessionSeatUnavailable)?;
        let AdmissionRollbackLease::Reserved(lease) = &self.retained_reservations[index] else {
            return Err(retained);
        };
        let verified = match (&proof, ticket) {
            (Proof::PreCaptureUntainted { .. }, None) => {
                fence.is_untainted_pre_capture()
                    && lease.verify_profile_stage_on_disk("reserved", 0).is_ok()
            }
            (Proof::PostIntentNoCapture { .. }, Some(t)) => {
                fence.close_attempt_capture(t).is_ok()
                    && fence.is_quiescent_after_clean_intent()
                    && lease
                        .verify_profile_stage_on_disk("capture_intent", 1)
                        .is_ok()
            }
            (Proof::InProcessDisposedBeforeTransfer { .. }, Some(t)) => {
                fence.close_attempt_capture(t).is_ok()
                    && fence.is_quiescent_after_ticket_close()
                    && lease
                        .verify_profile_stage_on_disk("capture_intent", 1)
                        .is_ok()
            }
            _ => false,
        };
        if !verified {
            return Err(retained);
        }
        let AdmissionRollbackLease::Reserved(lease) = self.retained_reservations.swap_remove(index)
        else {
            return Err(retained);
        };
        match self.rollback_or_retain(lease) {
            crate::RecoveryOutcome::Completed => {
                self.profile_requests.remove(&binding.lifecycle);
                self.profile_capture_fences.remove(&binding.lifecycle);
                Ok(())
            }
            _ => Err(retained),
        }
    }

    /// Hand off the single SeatRegistry lease from retained profile admission
    /// to WorkerSessionLauncher without re-reserving or dropping the fence.
    pub(super) fn claim_profile_reservation(
        &mut self,
        handoff: crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> Result<ReservationTransfer, ReserveFailure> {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        let (binding, ticket) = handoff.into_parts();
        if self
            .claimed_profile_requests
            .contains_key(&binding.lifecycle)
            || !self.profile_binding_is_reserved(&binding)
        {
            return Err(ReserveFailure::NoEffects(
                SessionError::SessionSeatUnavailable,
            ));
        }
        let Some(index) = self.profile_lease_index(&binding) else {
            if let Some(entry) = self.profile_requests.get_mut(&binding.lifecycle) {
                entry.1 = Outcome::Indeterminate;
            }
            return Err(ReserveFailure::Indeterminate);
        };
        let Some(fence) = self.profile_capture_fences.get(&binding.lifecycle) else {
            if let Some(entry) = self.profile_requests.get_mut(&binding.lifecycle) {
                entry.1 = Outcome::Indeterminate;
            }
            return Err(ReserveFailure::Indeterminate);
        };
        let AdmissionRollbackLease::Reserved(lease) = &self.retained_reservations[index] else {
            return Err(ReserveFailure::Indeterminate);
        };
        let verified = lease.seat() == binding.seat
            && lease.lifecycle_id() == binding.lifecycle
            && Some(lease.generation()) == binding.generation.checked_add(1)
            && lease.capability_attempt()
            && self.admission.matches_reserved(lease)
            && fence.close_attempt_capture(ticket).is_ok()
            && fence.is_quiescent_after_ticket_close()
            && lease
                .verify_profile_stage_on_disk("capture_intent", 1)
                .is_ok();
        if !verified {
            if let Some(entry) = self.profile_requests.get_mut(&binding.lifecycle) {
                entry.1 = Outcome::Indeterminate;
            }
            return Err(ReserveFailure::Indeterminate);
        }
        let AdmissionRollbackLease::Reserved(lease) = self.retained_reservations.swap_remove(index)
        else {
            return Err(ReserveFailure::Indeterminate);
        };
        self.profile_requests.remove(&binding.lifecycle);
        self.claimed_profile_requests
            .insert(binding.lifecycle.clone(), binding);
        let transfer = Arc::new(Mutex::new(Some(lease)));
        self.reservation_transfers.push(Arc::clone(&transfer));
        Ok(transfer)
    }
}
include!("reservation_layout_tail.rs");
