use super::*;

pub(super) fn persist_new_record_to(
    ledger: &Option<Arc<Mutex<PersistentRecoveryLedger>>>,
    record: PersistentRecoveryRecord,
) -> Result<(), SessionError> {
    let Some(ledger) = ledger else {
        return Ok(());
    };
    ledger
        .lock()
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
        .create(record)
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)
}

impl SupervisorLoopState {
    pub(super) fn persist_transition(
        &self,
        seat: &str,
        lifecycle_id: &str,
        state: &str,
    ) -> Result<(), SessionError> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        let mut ledger = ledger
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        if ledger
            .records
            .get(lifecycle_id)
            .map(|record| record.seat.as_str())
            != Some(seat)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        ledger
            .transition(lifecycle_id, state)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)
    }

    pub(super) fn persist_resolve(
        &self,
        seat: &str,
        lifecycle_id: &str,
    ) -> Result<(), SessionError> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        let mut ledger = ledger
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        if ledger
            .records
            .get(lifecycle_id)
            .map(|record| record.seat.as_str())
            != Some(seat)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        ledger
            .resolve_and_remove(lifecycle_id)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)
    }
}
