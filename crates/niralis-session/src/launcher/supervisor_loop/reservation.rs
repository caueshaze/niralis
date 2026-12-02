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
                        .create_reserved_with_capability(
                            &lifecycle_id,
                            lease.attempt_id(),
                            lease.seat(),
                            lease.generation(),
                            capability_attempt,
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
