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
    pub(super) fn reserve_profile_request(&mut self, binding: crate::profile_supervisor_candidate::AttemptBinding) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        if let Some((prior, outcome)) = self.profile_requests.get(&binding.lifecycle) {
            return if prior == &binding { *outcome } else { Outcome::Unavailable };
        }
        if binding.attempt == 0 || binding.generation == 0 || binding.lifecycle.is_empty()
            || self.admission.current_generation(&binding.seat) != Some(binding.generation) {
            return Outcome::Unavailable;
        }
        // No worker, including one whose caller timed out, may be in flight.
        // Hold the fence before mutating the ledger; failure refuses admission.
        let Ok(fence) = niralis_discovery::try_fence_profile_captures() else { return Outcome::Unavailable; };
        // Publish an indeterminate result before attempting any mutable work.
        self.profile_requests.insert(binding.lifecycle.clone(), (binding.clone(), Outcome::Indeterminate));
        let outcome = match self.reserve_seat_bound(binding.seat.clone(), binding.lifecycle.clone(), true, Some(binding.clone())) {
            Ok(lease) => {
                self.retained_reservations.push(AdmissionRollbackLease::Reserved(lease));
                Outcome::Reserved
            }
            Err(ReserveFailure::NoEffects(_)) => Outcome::Unavailable,
            Err(ReserveFailure::Indeterminate) => Outcome::Indeterminate,
        };
        if matches!(outcome, Outcome::Reserved | Outcome::Indeterminate) {
            self.profile_capture_fences.insert(binding.lifecycle.clone(), fence);
        } // proven no-effect failure drops the fence
        if let Some(entry) = self.profile_requests.get_mut(&binding.lifecycle) { entry.1 = outcome; }
        outcome
    }
    fn profile_lease_index(&self, binding: &crate::profile_supervisor_candidate::AttemptBinding) -> Option<usize> {
        self.retained_reservations.iter().position(|l| {
            matches!(l, AdmissionRollbackLease::Reserved(lease) if lease.lifecycle_id() == binding.lifecycle)
        })
    }
    fn profile_binding_is_reserved(&self, binding: &crate::profile_supervisor_candidate::AttemptBinding) -> bool {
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
        let index = self.profile_lease_index(binding).ok_or(SessionError::SessionSeatUnavailable)?;
        let fence = self.profile_capture_fences.get(&binding.lifecycle).ok_or(SessionError::SessionSeatUnavailable)?;
        if !fence.is_untainted_pre_capture() {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        let AdmissionRollbackLease::Reserved(lease) = &mut self.retained_reservations[index] else {
            return Err(SessionError::SessionSeatUnavailable);
        };
        lease.record_profile_capture_intent()?;
        lease.verify_profile_stage_on_disk("capture_intent", 1)?;
        fence.authorize_attempt_capture().map_err(|_| SessionError::WorkerRecoveryIncomplete)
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
        let index = self.profile_lease_index(binding).ok_or(SessionError::SessionSeatUnavailable)?;
        let fence = self.profile_capture_fences.get(&binding.lifecycle).ok_or(SessionError::SessionSeatUnavailable)?;
        let AdmissionRollbackLease::Reserved(lease) = &self.retained_reservations[index] else {
            return Err(retained);
        };
        let verified = match (&proof, ticket) {
            (Proof::PreCaptureUntainted { .. }, None) => {
                fence.is_untainted_pre_capture() && lease.verify_profile_stage_on_disk("reserved", 0).is_ok()
            }
            (Proof::PostIntentNoCapture { .. }, Some(t)) => {
                fence.close_attempt_capture(t).is_ok()
                    && fence.is_quiescent_after_clean_intent()
                    && lease.verify_profile_stage_on_disk("capture_intent", 1).is_ok()
            }
            (Proof::InProcessDisposedBeforeTransfer { .. }, Some(t)) => {
                fence.close_attempt_capture(t).is_ok()
                    && fence.is_quiescent_after_ticket_close()
                    && lease.verify_profile_stage_on_disk("capture_intent", 1).is_ok()
            }
            _ => false,
        };
        if !verified {
            return Err(retained);
        }
        let AdmissionRollbackLease::Reserved(lease) = self.retained_reservations.swap_remove(index) else {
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
    pub(super) fn query_profile_request(&mut self, binding: &crate::profile_supervisor_candidate::AttemptBinding) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        let Some(ledger) = self.ledger.as_ref() else { return Outcome::Indeterminate; };
        let Ok(ledger) = ledger.lock() else { return Outcome::Indeterminate; };
        if ledger.startup_quarantined() || ledger.record_set_classification().global_quarantine { return Outcome::Indeterminate; }
        let Some(store) = self.precommit_store.as_ref() else { return Outcome::Indeterminate; };
        let Ok(store) = store.lock() else { return Outcome::Indeterminate; };
        let disk = store.query_profile_retention(binding);
        if let Some((prior, outcome)) = self.profile_requests.get(&binding.lifecycle) {
            if prior != binding { return Outcome::Unavailable; }
            return match outcome {
                Outcome::Reserved if disk == Outcome::Retained => Outcome::Reserved,
                _ => Outcome::Indeterminate,
            };
        }
        disk
    }
    pub(super) fn prune_transfers(&mut self) {
        self.reservation_transfers
            .retain(|transfer| transfer.lock().map_or(true, |slot| slot.is_some()));
        self.pending_transfers
            .retain(|transfer| transfer.lock().map_or(true, |slot| slot.is_some()));
    }

    pub(super) fn reserve_seat(
        &mut self,
        seat: String,
        lifecycle_id: String,
    ) -> Result<AdmissionLease, ReserveFailure> {
        self.reserve_seat_with_capability(seat, lifecycle_id, false)
    }

    pub(super) fn reserve_seat_with_capability(
        &mut self,
        seat: String,
        lifecycle_id: String,
        capability_attempt: bool,
    ) -> Result<AdmissionLease, ReserveFailure> {
        self.reserve_seat_bound(seat, lifecycle_id, capability_attempt, None)
    }

    fn reserve_seat_bound(&mut self, seat: String, lifecycle_id: String, capability_attempt: bool, profile_request: Option<crate::profile_supervisor_candidate::AttemptBinding>) -> Result<AdmissionLease, ReserveFailure> {
        if capability_attempt && (self.precommit_store.is_none() || self.ledger.is_none()) {
            return Err(ReserveFailure::NoEffects(
                SessionError::PersistentRecoveryUnavailable,
            ));
        }
        if seat.is_empty() {
            return Err(ReserveFailure::NoEffects(
                SessionError::SessionSeatUnavailable,
            ));
        }
        let previous_vt = self
            .recovery_provider
            .capture_previous_vt(&seat)
            .map_err(|_| ReserveFailure::NoEffects(SessionError::WorkerIoFailed))?;
        let recovery = self.recovery_admission_state(&seat);
        let mut lease = self
            .admission
            .reserve(&seat, lifecycle_id.clone(), recovery, previous_vt)
            .map_err(ReserveFailure::NoEffects)?;
        if let Some(store) = &self.precommit_store {
            let result = store
                .lock()
                .map_err(|_| SessionError::PersistentRecoveryUnavailable)
                .and_then(|mut store| {
                    store
                        .create_reserved_bound(
                            &lifecycle_id, lease.attempt_id(), lease.seat(), lease.generation(), capability_attempt, profile_request,
                        )
                        .map_err(|_| SessionError::PersistentRecoveryUnavailable)
                });
            match result {
                Ok(binding) => {
                    if lease
                        .attach_precommit_runtime(binding, store.clone())
                        .is_err()
                    {
                        self.retained_reservations
                            .push(AdmissionRollbackLease::Reserved(lease));
                        return Err(ReserveFailure::Indeterminate);
                    }
                }
                Err(_) => {
                    // The store may have failed after rename or fsync; retain the lease
                    // and leave the seat reserved until recovery can establish the result.
                    self.retained_reservations
                        .push(AdmissionRollbackLease::Reserved(lease));
                    return Err(ReserveFailure::Indeterminate);
                }
            }
        }
        Ok(lease)
    }

    pub(super) fn rollback_or_retain(&mut self, lease: AdmissionLease) -> crate::RecoveryOutcome {
        let mut lease = AdmissionRollbackLease::Reserved(lease);
        match self.admission.cancel_retained(&mut lease) {
            Ok(()) => crate::RecoveryOutcome::Completed,
            Err(_) => {
                self.retained_reservations.push(lease);
                crate::RecoveryOutcome::Failed
            }
        }
    }

    pub(super) fn cancel_admission(
        &mut self,
        lease: AdmissionRollbackLease,
    ) -> Result<(), SessionError> {
        self.admission.cancel(lease)
    }
}
