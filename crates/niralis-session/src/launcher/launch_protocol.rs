impl WorkerSessionLauncher {
    #[allow(clippy::too_many_arguments)]
    fn wait_launch_response(
        &self,
        attempt: &mut WorkerAttempt,
        deadline: Instant,
        worker_id: String,
        worker_pid: u32,
        seat: &str,
        transaction_generation: u64,
        transaction_attempt_id: u64,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
        cancel: &crate::AttemptCancelState,
        allow_fixture_direct_probe: bool,
        owned_capture: &mut Option<crate::i1c_owner::OwnedCapture>,
        pending_guard: &mut Option<PendingSupervisorGuard>,
    ) -> Result<
        (
            Result<crate::WorkerEnvelope<WorkerResponse>, SessionError>,
            PendingLaunchPhase,
        ),
        SessionError,
    > {
        let mut phase = PendingLaunchPhase::Spawned;
        let mut control_transaction = None;
        let response_result = loop {
            if cancel.is_cancellation_requested() {
                break Err(SessionError::LoginCancelled);
            }
            let event = attempt.wait_reader(deadline);
            if cancel.is_cancellation_requested() {
                break Err(SessionError::LoginCancelled);
            }
            match event {
                Ok(response) if response.version != crate::WORKER_PROTOCOL_VERSION => {
                    break Err(SessionError::WorkerProtocolFailed);
                }
                Ok(WorkerEnvelope {
                    message:
                        WorkerResponse::Preparing {
                            worker_id: event_worker_id,
                            transaction,
                        },
                    ..
                }) => {
                    if !matches!(phase, PendingLaunchPhase::Spawned)
                        || event_worker_id != worker_id
                        || !valid_transaction(&transaction, &worker_id, seat, transaction_generation, transaction_attempt_id, "preparing")
                    {
                        break Err(SessionError::WorkerProtocolFailed);
                    }
                    phase = PendingLaunchPhase::Preparing;
                }
                Ok(WorkerEnvelope {
                    message:
                        WorkerResponse::PayloadScopePrepared {
                            worker_id: event_worker_id,
                            transaction,
                            expected_worker_pid,
                            session_pid,
                            registration_nonce,
                            scope_identity,
                        },
                    ..
                }) => {
                    if !matches!(phase, PendingLaunchPhase::Preparing)
                        || event_worker_id != worker_id
                        || expected_worker_pid != worker_pid
                        || session_pid == 0
                        || registration_nonce.is_empty()
                        || registration_nonce.len() > 128
                        || !scope_identity.validate()
                        || !valid_transaction(&transaction, &worker_id, seat, transaction_generation, transaction_attempt_id, "scope_prepared")
                    {
                        break Err(SessionError::WorkerProtocolFailed);
                    }
                    if cancel.is_cancellation_requested() {
                        break Err(SessionError::LoginCancelled);
                    }
                    self.supervisor.record_prepared_scope(
                        seat,
                        &worker_id,
                        worker_pid,
                        session_pid,
                        scope_identity.clone(),
                        registration_nonce.clone(),
                    )?;
                    // Preparation is only a request to enter the rendezvous phase.
                    // record_prepared_scope must succeed before it can be sent;
                    // it does not authorize the subsequent ACK or CommitExec.
                    if attempt.has_direct_probe() || owned_capture.is_some() {
                        if cancel.is_cancellation_requested() {
                            break Err(SessionError::LoginCancelled);
                        }
                        if attempt.send_supervisor_control_request(
                            WorkerControlRequest::PrepareProbeCapability {
                                transaction: crate::ControlTransactionIdentity::from_worker(
                                    &transaction, "prepare_probe_capability", 0,
                                ),
                                worker_id: worker_id.clone(),
                                expected_worker_pid: worker_pid,
                                expected_probe_pid: session_pid,
                                registration_nonce: registration_nonce.clone(),
                                scope_identity: scope_identity.clone(),
                            }
                        ).is_err() {
                            break Err(SessionError::WorkerIoFailed);
                        }
                    }
                    // The listener cannot be used until record_prepared_scope
                    // completed. No ACK is sent on missing/invalid peer or
                    // while the capability confirmation is not implemented.
                    if let Err(error) = dispatch_probe_transfer_after_scope(
                        attempt,
                        &self.supervisor,
                        owned_capture,
                        pending_guard,
                        cancel,
                        seat,
                        &worker_id,
                        worker_pid,
                        session_pid,
                        transaction_attempt_id,
                        &scope_identity,
                        &registration_nonce,
                        deadline,
                        allow_fixture_direct_probe,
                    ) {
                        break Err(error);
                    }
                    #[cfg(feature = "supervisor-test-fixtures")]
                    if allow_fixture_direct_probe {
                        fire_cancel_hook(&self.test_cancel_hooks.post_transfer);
                    }
                    phase = PendingLaunchPhase::ScopeRegistered {
                        identity: scope_identity,
                        registration_nonce: registration_nonce.clone(),
                    };
                    control_transaction = Some(transaction.clone());
                    if cancel.is_cancellation_requested() {
                        break Err(SessionError::LoginCancelled);
                    }
                    if attempt
                        .send_supervisor_control_request(WorkerControlRequest::PayloadScopeRegistered {
                            transaction: crate::ControlTransactionIdentity::from_worker(
                                &transaction, "scope_registered", 1,
                            ),
                            worker_id: worker_id.clone(),
                            expected_worker_pid: worker_pid,
                            registration_nonce,
                        })
                        .is_err()
                    {
                        break Err(SessionError::WorkerIoFailed);
                    }
                    self.supervisor
                        .mark_payload_registered(seat, &worker_id, worker_pid)?;
                }
                Ok(WorkerEnvelope {
                    message: WorkerResponse::PamPrompt {
                        worker_id: event_worker_id,
                        expected_worker_pid,
                        transaction,
                        prompt,
                    },
                    ..
                }) => {
                    if !matches!(phase, PendingLaunchPhase::Preparing) {
                        break Err(SessionError::WorkerProtocolFailed);
                    }
                    let pam_authority = pending_guard
                        .as_mut()
                        .and_then(|guard| guard.transaction.as_mut())
                        .and_then(|transaction| transaction.conversation_mut());
                    if let Err(error) = forward_pam_prompt(
                        attempt, event_worker_id, expected_worker_pid, transaction, prompt,
                        &worker_id, worker_pid, seat, transaction_generation, transaction_attempt_id,
                        deadline, conversation.as_ref(), pam_authority, cancel,
                    ) {
                        break Err(error);
                    }
                }
                Ok(WorkerEnvelope {
                    message: WorkerResponse::PayloadScopeReleaseReady { worker_id: event_worker_id },
                    ..
                }) => {
                    let (identity, registration_nonce) = match &phase {
                        PendingLaunchPhase::ScopeRegistered { identity, registration_nonce }
                            if event_worker_id == worker_id =>
                        {
                            (identity.clone(), registration_nonce.clone())
                        }
                        _ => break Err(SessionError::WorkerProtocolFailed),
                    };
                    let request = match attempt.read_supervisor_control_request() {
                        Ok(request) if request.version == crate::WORKER_CONTROL_PROTOCOL_VERSION => {
                            request.message
                        }
                        _ => break Err(SessionError::WorkerProtocolFailed),
                    };
                    let Some(transaction) = control_transaction.as_ref() else {
                        break Err(SessionError::WorkerProtocolFailed);
                    };
                    let WorkerControlRequest::PayloadScopeReleaseRequested {
                        transaction: request_transaction, worker_id: req_wid, expected_worker_pid,
                        registration_nonce: req_nonce, release_nonce, scope_identity, local_cleanup_succeeded,
                    } = request else {
                        break Err(SessionError::WorkerProtocolFailed);
                    };
                    if req_wid != worker_id
                        || expected_worker_pid != worker_pid
                        || req_nonce != registration_nonce
                        || scope_identity != identity
                        || !request_transaction.matches_worker(transaction, "scope_release_requested", 2)
                        || release_nonce.is_empty()
                        || release_nonce.len() > 128
                    {
                        break Err(SessionError::WorkerProtocolFailed);
                    }
                    debug!(local_cleanup_succeeded, "payload scope release requested; supervisor verifying registered scope");
                    let token = self.supervisor.begin_release(ReleaseRequest {
                        seat: seat.to_owned(), worker_id: worker_id.clone(), worker_pid,
                        registration_nonce: registration_nonce.clone(),
                        release_nonce: release_nonce.clone(), identity: identity.clone(),
                    })?;
                    let verification = self.release_verifier.verify(&identity, deadline);
                    self.supervisor.complete_release(token, verification.clone())?;
                    let response = match verification {
                        crate::ScopeReleaseVerification::Released => WorkerControlRequest::PayloadScopeReleased {
                            transaction: crate::ControlTransactionIdentity::from_worker(transaction, "scope_released", 3),
                            worker_id: worker_id.clone(), expected_worker_pid: worker_pid, registration_nonce, release_nonce,
                        },
                        crate::ScopeReleaseVerification::RecoveryRequired(reason) => WorkerControlRequest::PayloadScopeRecoveryRequired {
                            transaction: crate::ControlTransactionIdentity::from_worker(transaction, "scope_recovery_required", 3),
                            worker_id: worker_id.clone(), expected_worker_pid: worker_pid, registration_nonce, release_nonce, reason,
                        },
                    };
                    if attempt.send_supervisor_control_request(response).is_err() {
                        break Err(SessionError::WorkerIoFailed);
                    }
                }
                terminal => break terminal,
            }
        };
        Ok((response_result, phase))
    }
}

include!("launch_protocol_p2.rs");
