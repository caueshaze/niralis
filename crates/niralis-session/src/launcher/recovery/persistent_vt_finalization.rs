use super::*;
use std::io;

pub(crate) fn generic_operation_to_vt_state(
    state: DurableOperationState,
) -> DurableVtFinalizationState {
    match state {
        DurableOperationState::NotStarted => DurableVtFinalizationState::NotStarted,
        DurableOperationState::IntentPersisted { attempt_id } => {
            DurableVtFinalizationState::IntentPersisted { attempt_id }
        }
        DurableOperationState::Confirmed { attempt_id } => {
            DurableVtFinalizationState::Confirmed { attempt_id }
        }
        DurableOperationState::Failed {
            attempt_id,
            failure_class,
        } => DurableVtFinalizationState::Failed {
            attempt_id,
            failure_class,
        },
        DurableOperationState::Indeterminate { attempt_id, stage } => {
            DurableVtFinalizationState::Indeterminate { attempt_id, stage }
        }
    }
}

impl PersistentRecoveryLedger {
    pub(crate) fn operation_retained(&mut self, id: &str, attempt_id: u64) -> io::Result<()> {
        let mut next = self
            .records
            .get(id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "recovery record"))?;
        if !matches!(next.operation_ledger.vt_disallocate, DurableVtFinalizationState::IntentPersisted { attempt_id: current } if current == attempt_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retained VT result does not match its durable intent",
            ));
        }
        next.operation_ledger.vt_disallocate = DurableVtFinalizationState::Retained { attempt_id };
        Self::stamp_retained_schema(&mut next);
        let current = next.state.clone();
        self.commit_transition(next, &current)
    }

    fn stamp_retained_schema(record: &mut PersistentRecoveryRecord) {
        if record.format_version == 3 {
            record.format_version = RECOVERY_FORMAT_VERSION;
        }
    }
}
