use niralis_session::{AttemptCancelState, RecoveryOutcome};

// Prior to backend handoff this owner has not started admission/authentication.
// Finalize that fact even when discovery, validation or rate limiting returns early.
pub(super) struct PreBackendGuard(pub(super) Option<AttemptCancelState>);
impl Drop for PreBackendGuard {
    fn drop(&mut self) {
        if let Some(state) = &self.0 {
            let _ = state.fail_without_cancel(RecoveryOutcome::Completed);
        }
    }
}
