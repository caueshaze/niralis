use super::*;

pub(crate) fn vt_finalization_attempt(state: DurableVtFinalizationState) -> Option<u64> {
    match state {
        DurableVtFinalizationState::NotStarted => None,
        DurableVtFinalizationState::IntentPersisted { attempt_id }
        | DurableVtFinalizationState::Confirmed { attempt_id }
        | DurableVtFinalizationState::Retained { attempt_id }
        | DurableVtFinalizationState::Failed { attempt_id, .. }
        | DurableVtFinalizationState::Indeterminate { attempt_id, .. } => Some(attempt_id),
    }
}

pub(crate) fn vt_attempt_missing_finalization_result(record: &PersistentRecoveryRecord) -> bool {
    record.vt_recovery_attempts.iter().any(|attempt| {
        matches!(
            attempt.state,
            crate::VtRecoveryAttemptState::Confirmed
                | crate::VtRecoveryAttemptState::Failed { .. }
                | crate::VtRecoveryAttemptState::Indeterminate
        ) && !matches!(
            record.operation_ledger.vt_disallocate,
            DurableVtFinalizationState::Confirmed { .. }
                | DurableVtFinalizationState::Retained { .. }
                | DurableVtFinalizationState::Failed { .. }
                | DurableVtFinalizationState::Indeterminate { .. }
        )
    })
}
