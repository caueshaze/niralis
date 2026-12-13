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

    #[allow(clippy::too_many_arguments)]
    fn register_commit_outcome(
        &self,
        capability_unconfirmed: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_drop_reply: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_mismatch_registration: bool,
        admission_transaction: login_transaction::PendingLaunchTransaction,
        child: Arc<Mutex<Child>>,
        supervisor_channel: UnixStream,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_supervisor_transport: Option<worker_attempt::FixtureSupervisorTransportHandle>,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_inherited_supervisor_control: bool,
        session: StartedSession,
        session_pid: u32,
        session_pgid: u32,
        worker_id: String,
        logind_session_id: crate::LogindSessionId,
        payload_scope: crate::PayloadScopeIdentity,
        registration_nonce: String,
        control_path: PathBuf,
        control_dir: TempDir,
        attempt: &mut WorkerAttempt,
        pending_guard: &mut Option<PendingSupervisorGuard>,
        cancel: &crate::AttemptCancelState,
        using_owned_capture: bool,
        _requires_profile_capability: bool,
        _allow_fixture_direct_probe: bool,
    ) -> Result<RuntimeSessionId, SessionError> {
        let outcome = self.supervisor.register_outcome(
            capability_unconfirmed,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_drop_reply,
            #[cfg(feature = "supervisor-test-fixtures")]
            fixture_mismatch_registration,
            admission_transaction,
            child,
            supervisor_channel,
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_supervisor_transport,
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            fixture_inherited_supervisor_control,
            session,
            session_pid,
            session_pgid,
            worker_id,
            logind_session_id,
            payload_scope,
            registration_nonce,
            control_path,
            control_dir,
        );
        match outcome {
            SupervisorCallOutcome::Completed(runtime_id) => {
                pending_guard.take();
                attempt.retain_by_supervisor();
                #[cfg(feature = "supervisor-test-fixtures")]
                let completion = if using_owned_capture {
                    cancel.complete_owned_probe_commit()
                } else if _requires_profile_capability && _allow_fixture_direct_probe {
                    cancel.complete_fixture_probe_commit()
                } else {
                    cancel.complete_commit()
                };
                #[cfg(not(feature = "supervisor-test-fixtures"))]
                let completion = if using_owned_capture {
                    cancel.complete_owned_probe_commit()
                } else {
                    cancel.complete_commit()
                };
                if completion.is_err() {
                    return Err(SessionError::WorkerRecoveryIncomplete);
                }
                #[cfg(feature = "supervisor-test-fixtures")]
                fire_cancel_hook(&self.test_cancel_hooks.post_registration);
                Ok(runtime_id)
            }
            SupervisorCallOutcome::Failed(error) => {
                pending_guard.take();
                kill_and_finish_attempt(attempt);
                let uncertain = cancel.remote_executable_unconfirmed();
                let _ = cancel.fail_commit(crate::RecoveryOutcome::Failed);
                Err(if uncertain {
                    SessionError::WorkerRecoveryIncomplete
                } else {
                    error
                })
            }
            SupervisorCallOutcome::Indeterminate => {
                pending_guard.take();
                kill_and_finish_attempt(attempt);
                let _ = cancel.fail_commit(crate::RecoveryOutcome::Indeterminate);
                Err(SessionError::WorkerRecoveryIncomplete)
            }
        }
    }
}
