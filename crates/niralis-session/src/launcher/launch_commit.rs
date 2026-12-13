fn consume_pending_conversation(
    pending_guard: &mut Option<PendingSupervisorGuard>,
) -> Result<(), SessionError> {
    pending_guard
        .as_mut()
        .expect("PAM launch owns pending login transaction")
        .consume_authenticated_conversation()?;
    Ok(())
}

impl WorkerSessionLauncher {
    fn begin_commit_and_consume_pending(
        &self,
        attempt: &mut WorkerAttempt,
        pending_guard: &mut Option<PendingSupervisorGuard>,
        owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
        cancel: &crate::AttemptCancelState,
        _requires_profile_capability: bool,
        _allow_fixture_direct_probe: bool,
    ) -> Result<bool, SessionError> {
        #[cfg(any(test, feature = "supervisor-test-fixtures"))]
        fire_cancel_hook(&self.test_cancel_hooks.pre_commit);
        let using_owned_capture = owned_capture.is_some();
        #[cfg(feature = "supervisor-test-fixtures")]
        let commit_result = if using_owned_capture {
            cancel.begin_owned_probe_commit()
        } else if _requires_profile_capability && _allow_fixture_direct_probe {
            cancel.begin_fixture_probe_commit()
        } else {
            cancel.begin_commit()
        };
        #[cfg(not(feature = "supervisor-test-fixtures"))]
        let commit_result = if using_owned_capture {
            cancel.begin_owned_probe_commit()
        } else {
            cancel.begin_commit()
        };
        if commit_result.is_err() {
            return Err(abort_non_started_attempt(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
            ));
        }
        // CommitAuthorized is irrevocable; never roll back owned_capture after it.
        let _ = owned_capture.take();
        if let Err(error) = consume_pending_conversation(pending_guard) {
            let (outcome, _) = abort_attempt_and_rollback_pending(
                attempt,
                pending_guard,
                owned_capture,
                cancel,
                false,
            );
            let _ = cancel.fail_commit(outcome);
            return Err(
                if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                    SessionError::WorkerRecoveryIncomplete
                } else {
                    error
                },
            );
        }
        attempt.finish();
        Ok(using_owned_capture)
    }
}
