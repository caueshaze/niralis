use super::super::persistent::DurableVtFinalizationState;
use super::*;

pub(crate) fn previous_boot_vt_operation_policy(
    state: DurableVtFinalizationState,
) -> PreviousBootOperationPolicy {
    match state {
        DurableVtFinalizationState::Confirmed { .. } => {
            PreviousBootOperationPolicy::HistoricalConfirmed
        }
        DurableVtFinalizationState::Retained { .. } => {
            PreviousBootOperationPolicy::HistoricalRetained
        }
        DurableVtFinalizationState::Failed { .. } => PreviousBootOperationPolicy::HistoricalFailed,
        DurableVtFinalizationState::IntentPersisted { .. }
        | DurableVtFinalizationState::Indeterminate { .. } => {
            PreviousBootOperationPolicy::HistoricalIndeterminateNeverReplay
        }
        DurableVtFinalizationState::NotStarted => {
            PreviousBootOperationPolicy::EligibleForReadOnlyResolutionPlanning
        }
    }
}
