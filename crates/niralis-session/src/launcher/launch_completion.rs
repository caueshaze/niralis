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

    #[allow(clippy::too_many_arguments)]
    fn start_worker_with_conversation_cancel_and_handoff(
        &self,
        mut request: WorkerRequest,
        expected: StartedSession,
        install_control: bool,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        attempt_id_hint: u64,
        external_cancel: Option<crate::AttemptCancelState>,
        mut profile_handoff: Option<
            crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
        >,
    ) -> Result<(StartedSession, RuntimeSessionId), SessionError> {
        self.supervisor.retry_unresolved_cleanup();
        let external_for_handoff = external_cancel.clone();
        let (cancel, _attempt_registration_guard) = match validate_and_prepare_attempt_cancel(
            &self.active_attempts,
            &request,
            attempt_id_hint,
            external_cancel,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                if let (Some(handoff), Some(ext)) = (profile_handoff.take(), external_for_handoff) {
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
        let requires_pending_lifecycle = matches!(&request, WorkerRequest::PamSession(_));
        let requires_profile_capability = matches!(&request, WorkerRequest::PamSession(pam) if pam.expected_launch_mode == crate::SessionExecPlanMode::TrustedProfile);
        let has_profile_handoff = profile_handoff.is_some();
        if requires_profile_capability && profile_handoff.is_none() {
            let allowed = self.legacy_profile_gate.lock().map(|mut gate| gate.begin()).unwrap_or(false);
            if !allowed {
                let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Completed);
                return Err(SessionError::WorkerRecoveryIncomplete);
            }
        }
        let requested_seat = match &request {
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
            install_control_request(&mut request, control_path.clone(), worker_id.clone());
        }
        let mut seat_reservation = if requires_pending_lifecycle {
            let reserve_op = crate::next_cancel_operation_id();
            let begin_reserve = if requires_profile_capability {
                cancel.begin_reservation_with_executable(reserve_op)
            } else {
                cancel.begin_operation(reserve_op)
            };
            if begin_reserve.is_err() {
                if let Some(handoff) = profile_handoff.take() {
                    let outcome = self.rollback_unclaimed_profile_handoff(handoff, &cancel);
                    return Err(map_cancel_recovery_error(outcome));
                }
                let _ = cancel.ensure_pre_admission();
                return Err(SessionError::LoginCancelled);
            }
            if let Some(handoff) = profile_handoff.take() {
                let lease = match self.supervisor.claim_profile_reservation_outcome(handoff) {
                    SupervisorCallOutcome::Completed(lease) => lease,
                    SupervisorCallOutcome::Failed(_) | SupervisorCallOutcome::Indeterminate => {
                        let _ = cancel.fail_operation_indeterminate(reserve_op);
                        return Err(SessionError::WorkerRecoveryIncomplete);
                    }
                };
                let mut guard = Some((SeatReservationGuard {
                    supervisor: self.supervisor.clone(),
                    lease: Some(lease),
                },));
                if cancel.complete_arbiter_reservation_handoff(reserve_op).is_err()
                    || cancel.is_cancellation_requested()
                {
                    let outcome = rollback_reserved_seat(&mut guard, &cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                #[cfg(test)]
                fire_cancel_hook(&self.test_cancel_hooks.post_reserve);
                guard
            } else {
                let lease = match self.supervisor.reserve_seat_outcome(
                    &requested_seat,
                    &worker_id,
                    requires_profile_capability,
                ) {
                    SupervisorCallOutcome::Completed(lease) => lease,
                    SupervisorCallOutcome::Failed(err) => {
                        let _ = cancel.complete_operation(reserve_op, false);
                        return Err(
                            if cancel.phase() == crate::AttemptCancelPhase::RecoveryCompleted {
                                SessionError::LoginCancelled
                            } else {
                                let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                                err
                            },
                        );
                    }
                    SupervisorCallOutcome::Indeterminate => {
                        let _ = cancel.fail_operation_indeterminate(reserve_op);
                        return Err(SessionError::WorkerRecoveryIncomplete);
                    }
                };
                let mut guard = Some((SeatReservationGuard {
                    supervisor: self.supervisor.clone(),
                    lease: Some(lease),
                },));
                #[cfg(test)]
                fire_cancel_hook(&self.test_cancel_hooks.reserve_in_flight);
                if cancel.complete_operation(reserve_op, true).is_err() {
                    let outcome = rollback_reserved_seat(&mut guard, &cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                if cancel.is_cancellation_requested() {
                    let outcome = rollback_reserved_seat(&mut guard, &cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                #[cfg(test)]
                fire_cancel_hook(&self.test_cancel_hooks.post_reserve);
                guard
            }
        } else {
            None
        };
        let deadline = Instant::now() + self.timeout;
        let transaction_generation = seat_reservation
            .as_ref()
            .and_then(|guard| guard.0.lease.as_ref())
            .map_or(0, |lease| lease.generation());
        let transaction_attempt_id = seat_reservation
            .as_ref()
            .and_then(|guard| guard.0.lease.as_ref())
            .map_or(0, |lease| lease.attempt_id());
        #[cfg(feature = "supervisor-test-fixtures")]
        let allow_fixture_direct_probe = self.fixture_allow_direct_probe_capability;
        #[cfg(not(feature = "supervisor-test-fixtures"))]
        let allow_fixture_direct_probe = false;
        let allow_owned_profile =
            allow_fixture_direct_probe || (has_profile_handoff && cancel.has_any_owner_selection());
        let mut owned_capture = if requires_pending_lifecycle {
            if let WorkerRequest::PamSession(request) = &mut request {
                *request.transaction = crate::WorkerTransactionIdentity {
                    transaction_id: worker_id.clone(),
                    admission_attempt_id: transaction_attempt_id,
                    lifecycle_id: worker_id.clone(),
                    seat: requested_seat.clone(),
                    seat_generation: transaction_generation,
                    stage: crate::WORKER_TRANSACTION_STAGE_RESERVED.to_owned(),
                };
                if let Err(err) = bind_and_validate_pam_launch_plan(request, allow_owned_profile) {
                    let cancelled = cancel.is_cancellation_requested();
                    let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, cancelled);
                    return Err(if cancelled {
                        map_cancel_recovery_error(outcome)
                    } else if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                        SessionError::WorkerRecoveryIncomplete
                    } else {
                        err
                    });
                }
                if requires_profile_capability && cancel.has_any_owner_selection() {
                    if cancel.is_cancellation_requested() {
                        let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, true);
                        return Err(map_cancel_recovery_error(outcome));
                    }
                    let Some(prepared) = cancel.take_pending_owner_selection() else {
                        let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, false);
                        return Err(if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                            SessionError::WorkerRecoveryIncomplete
                        } else {
                            SessionError::WorkerProtocolFailed
                        });
                    };
                    let binding = match crate::capability_transport::worker_binding(request) {
                        Ok(binding) => binding,
                        Err(_) => {
                            let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, false);
                            return Err(if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                                SessionError::WorkerRecoveryIncomplete
                            } else {
                                SessionError::WorkerProtocolFailed
                            });
                        }
                    };
                    #[cfg(feature = "supervisor-test-fixtures")]
                    let owner_res = if allow_fixture_direct_probe {
                        crate::i1c_owner::OwnedCapture::fixture_spawn_prepared(
                            &self.capability_owner_path,
                            &self.session_probe_path,
                            prepared,
                            binding,
                        )
                    } else {
                        crate::i1c_owner::OwnedCapture::spawn(
                            &self.capability_owner_path,
                            prepared,
                            binding,
                        )
                    };
                    #[cfg(not(feature = "supervisor-test-fixtures"))]
                    let owner_res = crate::i1c_owner::OwnedCapture::spawn(
                        &self.capability_owner_path,
                        prepared,
                        binding,
                    );
                    match owner_res {
                        Ok(owner) => {
                            request.probe_rendezvous = Some(owner.rendezvous(transaction_attempt_id));
                            request.expected_verity = Some(owner.verity_digest());
                            Some(owner)
                        }
                        Err(_) => {
                            let cancelled = cancel.is_cancellation_requested();
                            let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, cancelled);
                            return Err(if cancelled {
                                map_cancel_recovery_error(outcome)
                            } else {
                                SessionError::WorkerRecoveryIncomplete
                            });
                        }
                    }
                } else {
                    if requires_profile_capability {
                        request.expected_verity = cancel.pending_executable_verity_digest();
                    }
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let connection_binding = match &request {
            WorkerRequest::PamSession(request) => request.connection.clone(),
            WorkerRequest::PrepareSession { .. } => None,
        };
        let spawn_op = crate::next_cancel_operation_id();
        if requires_pending_lifecycle {
            if cancel.begin_spawn(spawn_op).is_err() {
                let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, true);
                return Err(map_cancel_recovery_error(outcome));
            }
        } else if cancel.begin_operation(spawn_op).is_err() {
            let _ = cancel.ensure_pre_admission();
            return Err(SessionError::LoginCancelled);
        }
        let mut attempt = match WorkerAttempt::spawn(
            &self.worker_path,
            &self.worker_environment,
            request,
            #[cfg(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            ))]
            self.fixture_supervisor_transport,
            #[cfg(not(any(
                test,
                feature = "integration-test-control",
                feature = "supervisor-test-fixtures"
            )))]
            false,
        ) {
            Ok(attempt) => attempt,
            Err(spawn_err) => {
                if requires_pending_lifecycle {
                    let _ = cancel.complete_spawn(spawn_op, false, None);
                    let cancelled = cancel.is_cancellation_requested();
                    let outcome = rollback_reserved_seat(&mut seat_reservation, &cancel, cancelled);
                    return Err(if cancelled {
                        map_cancel_recovery_error(outcome)
                    } else if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                        SessionError::WorkerRecoveryIncomplete
                    } else {
                        spawn_err
                    });
                }
                let _ = cancel.complete_operation(spawn_op, false);
                return Err(
                    if cancel.phase() == crate::AttemptCancelPhase::RecoveryCompleted {
                        SessionError::LoginCancelled
                    } else {
                        let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                        spawn_err
                    },
                );
            }
        };
        let abort_hook = attempt.abort_hook();
        let spawn_result = if requires_pending_lifecycle {
            cancel.complete_spawn(spawn_op, true, Some(abort_hook))
        } else {
            cancel.complete_operation(spawn_op, false).map(|()| {
                if cancel.is_cancellation_requested() {
                    let _ = cancel.begin_recovery();
                    crate::AttemptCancelPhase::RecoveryInFlight
                } else {
                    crate::AttemptCancelPhase::PreAdmission
                }
            })
        };
        match spawn_result {
            Ok(crate::AttemptCancelPhase::RecoveryInFlight)
            | Ok(crate::AttemptCancelPhase::RecoveryCompleted)
            | Err(_) => {
                if requires_pending_lifecycle {
                    return Err(abort_spawned_reserved_attempt(
                        &mut attempt,
                        &mut seat_reservation,
                        &cancel,
                        true,
                    ));
                }
                return Err(abort_non_started_attempt(&mut attempt, &mut None, &mut None, &cancel));
            }
            Ok(_) => {}
        }
        let worker_pid = attempt.child_id();
        let mut transaction = if requires_pending_lifecycle {
            let lease = seat_reservation
                .as_mut()
                .expect("PAM launch seat reservation")
                .0
                .lease
                .take()
                .expect("seat reservation owns admission lease");
            let identity = connection_binding
                .map(|binding| {
                    login_transaction::GreeterConnectionIdentity::from_binding(
                        binding,
                        worker_id.clone(),
                    )
                })
                .unwrap_or_else(|| {
                    login_transaction::GreeterConnectionIdentity::private(worker_id.clone())
                });
            let tx = login_transaction::LoginTransaction::from_admission(
                lease,
                identity,
                expected.session.id.clone(),
                deadline,
            );
            let backend = match tx.attach_backend(
                login_transaction::UnboundLocalLoginBackend::private(),
                login_transaction::ValidatedWorkerChannel::private(worker_id.clone(), worker_pid),
            ) {
                Ok(backend) => backend,
                Err(error) => {
                    let (error, mut transaction) = *error;
                    if let Ok(lease) = transaction.take_lease() {
                        seat_reservation
                            .as_mut()
                            .expect("PAM launch seat reservation")
                            .0
                            .lease = Some(lease);
                    }
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        &mut attempt,
                        &mut seat_reservation,
                        &cancel,
                        cancelled,
                    );
                    return Err(if cancelled { cancel_err } else { error });
                }
            };
            let authenticated = match backend.authentication() {
                Ok(permit) => permit.authenticated(),
                Err(error) => {
                    let (error, mut backend) = *error;
                    if let Ok(lease) = backend.take_lease() {
                        seat_reservation
                            .as_mut()
                            .expect("PAM launch seat reservation")
                            .0
                            .lease = Some(lease);
                    }
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        &mut attempt,
                        &mut seat_reservation,
                        &cancel,
                        cancelled,
                    );
                    return Err(if cancelled { cancel_err } else { error });
                }
            };
            let prepared = authenticated.prepare();
            if !prepared.validate_expected(&worker_id, &expected.session.id) {
                let error = if prepared.persistence_failed() {
                    SessionError::PersistentRecoveryUnavailable
                } else {
                    SessionError::WorkerProtocolFailed
                };
                if let Ok((_, lease)) = prepared.take_admission_lease() {
                    seat_reservation
                        .as_mut()
                        .expect("PAM launch seat reservation")
                        .0
                        .lease = Some(lease);
                }
                let cancelled = cancel.is_cancellation_requested();
                let cancel_err = abort_spawned_reserved_attempt(
                    &mut attempt,
                    &mut seat_reservation,
                    &cancel,
                    cancelled,
                );
                return Err(if cancelled { cancel_err } else { error });
            }
            Some(prepared)
        } else {
            None
        };
        let mut pending_guard = if requires_pending_lifecycle {
            let pending_op = crate::next_cancel_operation_id();
            if cancel.begin_operation(pending_op).is_err() {
                if let Some(prepared) = transaction.take() {
                    if let Ok((_, lease)) = prepared.take_admission_lease() {
                        seat_reservation
                            .as_mut()
                            .expect("PAM launch seat reservation")
                            .0
                            .lease = Some(lease);
                    }
                }
                return Err(abort_spawned_reserved_attempt(
                    &mut attempt,
                    &mut seat_reservation,
                    &cancel,
                    true,
                ));
            }
            let (prepared, lease) = match transaction
                .take()
                .expect("PAM launch transaction")
                .take_admission_lease()
            {
                Ok(pair) => pair,
                Err(error) => {
                    let _ = cancel.complete_operation(pending_op, false);
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        &mut attempt,
                        &mut seat_reservation,
                        &cancel,
                        cancelled,
                    );
                    return Err(if cancelled { cancel_err } else { error });
                }
            };
            let pending_lease = match self.supervisor.begin_pending_outcome(
                lease,
                worker_pid,
                std::process::id(),
                expected.clone(),
                attempt.shared_child(),
            ) {
                Ok(pending_lease) => pending_lease,
                Err(Some((error, rollback))) => {
                    seat_reservation
                        .as_mut()
                        .expect("PAM launch seat reservation")
                        .0
                        .consume();
                    let _ = cancel.complete_operation(pending_op, false);
                    kill_and_finish_attempt(&mut attempt);
                    if cancel.is_cancellation_requested() {
                        let _ = cancel.confirm_recovery(rollback);
                        return Err(map_cancel_recovery_error(rollback));
                    }
                    let _ = cancel.fail_without_cancel(rollback);
                    return Err(if rollback == crate::RecoveryOutcome::Completed {
                        error
                    } else {
                        SessionError::WorkerRecoveryIncomplete
                    });
                }
                Err(None) => {
                    seat_reservation
                        .as_mut()
                        .expect("PAM launch seat reservation")
                        .0
                        .consume();
                    kill_and_finish_attempt(&mut attempt);
                    let _ = cancel.fail_operation_indeterminate(pending_op);
                    return Err(SessionError::WorkerRecoveryIncomplete);
                }
            };
            seat_reservation
                .as_mut()
                .expect("PAM launch seat reservation")
                .0
                .consume();
            let mut guard = Some(PendingSupervisorGuard {
                supervisor: self.supervisor.clone(),
                transaction: Some(prepared.pending(pending_lease)),
                expected_clean: false,
                worker_exit_status: None,
            });
            if cancel.complete_operation(pending_op, true).is_err()
                || cancel.is_cancellation_requested()
            {
                return Err(abort_non_started_attempt(
                    &mut attempt,
                    &mut guard,
                    &mut owned_capture,
                    &cancel,
                ));
            }
            guard
        } else {
            None
        };
        if cancel.is_cancellation_requested() {
            return Err(abort_non_started_attempt(
                &mut attempt,
                &mut pending_guard,
                &mut owned_capture,
                &cancel,
            ));
        }
        let writer_result = attempt.wait_writer(deadline);
        if cancel.is_cancellation_requested() {
            return Err(abort_non_started_attempt(
                &mut attempt,
                &mut pending_guard,
                &mut owned_capture,
                &cancel,
            ));
        }
        if requires_profile_capability && !allow_fixture_direct_probe && owned_capture.is_none() {
            // Unowned profile execution stays fail-closed here: abort the
            // unstarted attempt cleanly and roll back without sending an FD.
            drop(owned_capture.take());
            let cancelled = cancel.is_cancellation_requested();
            let (outcome, recovery) = abort_attempt_and_rollback_pending(
                &mut attempt,
                &mut pending_guard,
                &mut owned_capture,
                &cancel,
                cancelled,
            );
            if outcome != crate::RecoveryOutcome::Completed || recovery.is_err() {
                return Err(SessionError::WorkerRecoveryIncomplete);
            }
            return Err(if writer_result.is_err() {
                SessionError::WorkerIoFailed
            } else {
                SessionError::WorkerRecoveryIncomplete
            });
        }
        let (response_result, phase) = match self.wait_launch_response(
            &mut attempt,
            deadline,
            worker_id.clone(),
            worker_pid,
            &requested_seat,
            transaction_generation,
            transaction_attempt_id,
            conversation,
            &cancel,
            allow_fixture_direct_probe,
            &mut owned_capture,
            &mut pending_guard,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                let cancelled = cancel.is_cancellation_requested()
                    || matches!(error, SessionError::LoginCancelled);
                let pending_was_some = pending_guard.is_some();
                let (outcome, recovery) = abort_attempt_and_rollback_pending(
                    &mut attempt,
                    &mut pending_guard,
                    &mut owned_capture,
                    &cancel,
                    cancelled,
                );
                if pending_was_some {
                    return Err(if cancelled {
                        map_cancel_recovery_error(outcome)
                    } else if recovery.is_err()
                        || matches!(outcome, crate::RecoveryOutcome::Indeterminate)
                    {
                        SessionError::WorkerRecoveryIncomplete
                    } else {
                        error
                    });
                }
                return Err(error);
            }
        };
        let started_response = response_result
            .as_ref()
            .ok()
            .and_then(|response| match &response.message {
                WorkerResponse::Started { .. } => Some(()),
                _ => None,
            })
            .is_some();
        if started_response {
            let pre_commit_validation: Result<_, SessionError> = (|| {
                writer_result.as_ref().map_err(|e| e.clone())?;
                let response = response_result.as_ref().map_err(|e| e.clone())?;
                match &response.message {
                    WorkerResponse::Started {
                        session,
                        session_pid,
                        session_pgid,
                        fixture_version,
                        worker_id: started_worker_id,
                        logind_session_id,
                        transaction,
                    } if *session == expected
                        && matches!(fixture_version, 1..=7)
                        && (started_worker_id == &worker_id || started_worker_id.is_empty())
                        && session_pgid == session_pid
                        && valid_transaction(
                            transaction,
                            &worker_id,
                            &requested_seat,
                            transaction_generation,
                            transaction_attempt_id,
                            "started",
                        ) =>
                    {
                        let (payload_scope, registration_nonce) =
                            if let PendingLaunchPhase::ScopeRegistered {
                                identity,
                                registration_nonce,
                            } = &phase
                            {
                                debug!(
                                    unit = %identity.unit_name,
                                    nonce_len = registration_nonce.len(),
                                    "promoting pre-Started payload scope registration"
                                );
                                if identity.logind_session_id != *logind_session_id {
                                    return Err(SessionError::WorkerProtocolFailed);
                                }
                                (identity.clone(), registration_nonce.clone())
                            } else {
                                return Err(SessionError::WorkerProtocolFailed);
                            };
                        if !attempt.is_alive()? {
                            return Err(SessionError::WorkerExitedAfterStart);
                        }
                        Ok((
                            *session_pid,
                            *session_pgid,
                            logind_session_id.clone(),
                            payload_scope,
                            registration_nonce,
                        ))
                    }
                    _ => Err(SessionError::WorkerProtocolFailed),
                }
            })();
            match pre_commit_validation {
                Err(error) => {
                    let cancelled = cancel.is_cancellation_requested();
                    let (outcome, _) = abort_attempt_and_rollback_pending(
                        &mut attempt,
                        &mut pending_guard,
                        &mut owned_capture,
                        &cancel,
                        cancelled,
                    );
                    return Err(if cancelled {
                        map_cancel_recovery_error(outcome)
                    } else if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                        SessionError::WorkerRecoveryIncomplete
                    } else {
                        error
                    });
                }
                Ok((
                    session_pid,
                    session_pgid,
                    logind_session_id,
                    payload_scope,
                    registration_nonce,
                )) => {
                    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
                    fire_cancel_hook(&self.test_cancel_hooks.pre_commit);
                    let using_owned_capture = owned_capture.is_some();
                    #[cfg(feature = "supervisor-test-fixtures")]
                    let commit_result = if using_owned_capture {
                        cancel.begin_owned_probe_commit()
                    } else if requires_profile_capability && allow_fixture_direct_probe {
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
                            &mut attempt,
                            &mut pending_guard,
                            &mut owned_capture,
                            &cancel,
                        ));
                    }
                    // CommitAuthorized is irrevocable; never roll back owned_capture after it.
                    let _ = owned_capture.take();
                    if let Err(error) = consume_pending_conversation(&mut pending_guard) {
                        let (outcome, _) = abort_attempt_and_rollback_pending(
                            &mut attempt,
                            &mut pending_guard,
                            &mut owned_capture,
                            &cancel,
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
                    let supervisor_channel = attempt.take_supervisor_channel();
                    #[cfg(any(
                        test,
                        feature = "integration-test-control",
                        feature = "supervisor-test-fixtures"
                    ))]
                    let fixture_supervisor_transport = attempt.take_fixture_supervisor_transport();
                    let child = attempt.shared_child();
                    let admission_transaction = pending_guard
                        .as_mut()
                        .expect("PAM launch owns pending login transaction")
                        .take_transaction();
                    match self.supervisor.register_outcome(
                        cancel.remote_executable_unconfirmed(),
                        #[cfg(feature = "supervisor-test-fixtures")]
                        self.worker_environment.iter().any(|(key, value)| key == "NIRALIS_TEST_DROP_REGISTER_REPLY" && value == "1"),
                        #[cfg(feature = "supervisor-test-fixtures")]
                        self.worker_environment.iter().any(|(key, value)| key == "NIRALIS_TEST_MISMATCH_REGISTRATION" && value == "1"),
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
                        self.fixture_inherited_supervisor_control,
                        expected.clone(),
                        session_pid,
                        session_pgid,
                        worker_id,
                        logind_session_id,
                        payload_scope,
                        registration_nonce,
                        registered_control_path,
                        control_dir,
                    ) {
                        SupervisorCallOutcome::Completed(runtime_id) => {
                            pending_guard.take();
                            attempt.retain_by_supervisor();
                            #[cfg(feature = "supervisor-test-fixtures")]
                            let completion = if using_owned_capture {
                                cancel.complete_owned_probe_commit()
                            } else if requires_profile_capability && allow_fixture_direct_probe {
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
                            return Ok((expected, runtime_id));
                        }
                        SupervisorCallOutcome::Failed(error) => {
                            pending_guard.take();
                            kill_and_finish_attempt(&mut attempt);
                            let uncertain = cancel.remote_executable_unconfirmed();
                            let _ = cancel.fail_commit(crate::RecoveryOutcome::Failed);
                            return Err(if uncertain { SessionError::WorkerRecoveryIncomplete } else { error });
                        }
                        SupervisorCallOutcome::Indeterminate => {
                            pending_guard.take();
                            kill_and_finish_attempt(&mut attempt);
                            let _ = cancel.fail_commit(crate::RecoveryOutcome::Indeterminate);
                            return Err(SessionError::WorkerRecoveryIncomplete);
                        }
                    }
                }
            }
        }
        let cancelled_before_wait = cancel.is_cancellation_requested();
        let status_result = if !cancelled_before_wait && response_result.is_ok() {
            attempt.wait_child(deadline)
        } else {
            Ok(None)
        };
        let writer_failed = matches!(writer_result, Err(SessionError::WorkerIoFailed));
        let reader_failed = response_result.is_err();
        let status_failed = status_result.is_err();
        if cancelled_before_wait || writer_result.is_err() || reader_failed || status_failed {
            attempt.kill_and_reap();
        }
        attempt.finish();
        if cancelled_before_wait || cancel.is_cancellation_requested() {
            if pending_guard.is_some() {
                let (outcome, _) = abort_attempt_and_rollback_pending(
                    &mut attempt,
                    &mut pending_guard,
                    &mut owned_capture,
                    &cancel,
                    true,
                );
                return Err(map_cancel_recovery_error(outcome));
            }
            let _ = cancel.begin_recovery();
            let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
            return Err(SessionError::LoginCancelled);
        }

        if response_result.is_err() || status_result.is_err() {
            if pending_guard.is_some() {
                let (outcome, recovery) = abort_attempt_and_rollback_pending(
                    &mut attempt,
                    &mut pending_guard,
                    &mut owned_capture,
                    &cancel,
                    false,
                );
                return Err(
                    if recovery.is_ok() && !matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                        SessionError::WorkerDiedAndWasRecovered
                    } else {
                        SessionError::WorkerRecoveryIncomplete
                    },
                );
            }
            let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
            return Err(response_result
                .err()
                .or_else(|| status_result.err())
                .unwrap_or(SessionError::WorkerProtocolFailed));
        }
        if !writer_failed {
            if let Err(error) = writer_result {
                if pending_guard.is_some() {
                    let (outcome, recovery) = abort_attempt_and_rollback_pending(
                        &mut attempt,
                        &mut pending_guard,
                        &mut owned_capture,
                        &cancel,
                        false,
                    );
                    return Err(
                        if recovery.is_ok() && !matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                            error
                        } else {
                            SessionError::WorkerRecoveryIncomplete
                        },
                    );
                }
                let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
                return Err(error);
            }
        }
        let response = response_result?;
        let status = status_result?.ok_or(SessionError::WorkerProtocolFailed)?;
        debug!(?status, "session worker exited");
        // A protocol-level failure response is not evidence that a previously
        // transferred descriptor and all queued copies have been discarded.
        if cancel.remote_executable_unconfirmed() {
            let _ = abort_attempt_and_rollback_pending(
                &mut attempt,
                &mut pending_guard,
                &mut owned_capture,
                &cancel,
                cancel.is_cancellation_requested(),
            );
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        if let Some(guard) = pending_guard.as_mut() {
            guard.mark_expected_clean(status);
        }
        if cancel.is_cancellation_requested() {
            if pending_guard.is_some() {
                let (outcome, _) = rollback_pending_guard(&mut pending_guard, &cancel, true);
                return Err(map_cancel_recovery_error(outcome));
            }
            let _ = cancel.confirm_recovery(crate::RecoveryOutcome::Completed);
            return Err(SessionError::LoginCancelled);
        }
        if pending_guard.is_some() {
            let (_, abort_res) = rollback_pending_guard(&mut pending_guard, &cancel, false);
            abort_res?;
        }
        let mapped = map_response(response, status, expected);
        if mapped.is_ok() {
            if cancel.authorize_commit().is_err() {
                return Err(SessionError::LoginCancelled);
            }
        } else {
            let _ = cancel.fail_without_cancel(crate::RecoveryOutcome::Failed);
        }
        mapped.map(|session| (session, RuntimeSessionId::new("completed".to_owned())))
    }
}

fn bind_and_validate_pam_launch_plan(
    request: &mut crate::WorkerPamSessionRequest,
    allow_trusted_profile: bool,
) -> Result<(), SessionError> {
    request
        .launch_plan
        .validate_for_expected_mode(request.expected_launch_mode)
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    request
        .launch_plan
        .bind_worker_transaction(&request.transaction, request.connection.as_ref())
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    request
        .launch_plan
        .validate_for_worker_transaction(&request.transaction, request.connection.as_ref())
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    if allow_trusted_profile && request.launch_plan.is_trusted_profile() {
        return request
            .launch_plan
            .validate_contract()
            .map_err(|_| SessionError::WorkerProtocolFailed);
    }
    request
        .launch_plan
        .validate()
        .map_err(|_| SessionError::WorkerProtocolFailed)
}
