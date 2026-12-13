type LaunchEntryBindings = (
    (
        crate::AttemptCancelState,
        Option<crate::attempt_cancel::ActiveAttemptRegistrationGuard>,
        bool,
        bool,
        bool,
    ),
    (String, TempDir, PathBuf, String, PathBuf),
);

impl WorkerSessionLauncher {
    fn start_worker(
        &self,
        request: WorkerRequest,
        expected: StartedSession,
        install_control: bool,
    ) -> Result<(StartedSession, RuntimeSessionId), SessionError> {
        self.start_worker_with_conversation_and_cancel(
            request,
            expected,
            install_control,
            None,
            0,
            None,
        )
    }

    fn start_worker_with_conversation_and_cancel(
        &self,
        request: WorkerRequest,
        expected: StartedSession,
        install_control: bool,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        attempt_id_hint: u64,
        external_cancel: Option<crate::AttemptCancelState>,
    ) -> Result<(StartedSession, RuntimeSessionId), SessionError> {
        self.start_worker_with_conversation_cancel_and_handoff(
            request,
            expected,
            install_control,
            conversation,
            attempt_id_hint,
            external_cancel,
            None,
        )
    }

    fn prepare_launch_entry(
        &self,
        request: &mut WorkerRequest,
        profile_handoff: &mut Option<
            crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
        >,
        external_cancel: &mut Option<crate::AttemptCancelState>,
        external_for_handoff: &mut Option<crate::AttemptCancelState>,
        attempt_id_hint: u64,
        install_control: bool,
    ) -> Result<LaunchEntryBindings, SessionError> {
        let (cancel, _attempt_registration_guard) = match validate_and_prepare_attempt_cancel(
            &self.active_attempts,
            &*request,
            attempt_id_hint,
            external_cancel.take(),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                if let (Some(handoff), Some(ext)) =
                    (profile_handoff.take(), external_for_handoff.take())
                {
                    let cancelled = ext.is_cancellation_requested();
                    let outcome = self.rollback_unclaimed_profile_handoff(handoff, &ext);
                    if cancelled {
                        return Err(map_cancel_recovery_error(outcome));
                    }
                    if outcome != crate::RecoveryOutcome::Completed {
                        return Err(SessionError::WorkerRecoveryIncomplete);
                    }
                }
                return Err(err);
            }
        };
        let requires_pending_lifecycle = matches!(&*request, WorkerRequest::PamSession(_));
        let requires_profile_capability = matches!(&*request, WorkerRequest::PamSession(pam) if pam.expected_launch_mode == crate::SessionExecPlanMode::TrustedProfile);
        let has_profile_handoff = profile_handoff.is_some();
        if requires_profile_capability && profile_handoff.is_none() {
            let allowed = self.legacy_profile_gate.lock().map(|mut gate| gate.begin()).unwrap_or(false);
            if !allowed {
                let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Completed);
                return Err(SessionError::WorkerRecoveryIncomplete);
            }
        }
        let requested_seat = match &*request {
            WorkerRequest::PamSession(request) => match request
                .connection
                .as_ref()
                .map(|binding| binding.seat.clone())
                .filter(|seat| !seat.is_empty())
            {
                Some(seat) => seat,
                None => {
                    if let Some(handoff) = profile_handoff.take() {
                        let outcome = self.rollback_unclaimed_profile_handoff(handoff, &cancel);
                        if outcome != crate::RecoveryOutcome::Completed {
                            return Err(SessionError::WorkerRecoveryIncomplete);
                        }
                    } else {
                        let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                    }
                    return Err(SessionError::SessionSeatUnavailable);
                }
            },
            WorkerRequest::PrepareSession { .. } => String::new(),
        };
        let (control_dir, control_path, endpoint_worker_id) = match create_control_endpoint() {
            Ok(endpoint) => endpoint,
            Err(err) => {
                if let Some(handoff) = profile_handoff.take() {
                    let outcome = self.rollback_unclaimed_profile_handoff(handoff, &cancel);
                    if outcome != crate::RecoveryOutcome::Completed {
                        return Err(SessionError::WorkerRecoveryIncomplete);
                    }
                } else {
                    let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                }
                return Err(err);
            }
        };
        let worker_id = profile_handoff
            .as_ref()
            .map_or(endpoint_worker_id, |h| h.binding().lifecycle.clone());
        let registered_control_path = control_path.clone();
        if install_control {
            install_control_request(request, control_path.clone(), worker_id.clone());
        }
        Ok((
            (
                cancel,
                _attempt_registration_guard,
                requires_pending_lifecycle,
                requires_profile_capability,
                has_profile_handoff,
            ),
            (
                requested_seat,
                control_dir,
                control_path,
                worker_id,
                registered_control_path,
            ),
        ))
    }
}
