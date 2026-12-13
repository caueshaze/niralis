impl WorkerSessionLauncher {
    fn prepare_transaction_context(
        &self,
        seat_reservation: &Option<(SeatReservationGuard,)>,
        cancel: &crate::AttemptCancelState,
        has_profile_handoff: bool,
    ) -> (Instant, u64, u64, bool, bool) {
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
        (
            deadline,
            transaction_generation,
            transaction_attempt_id,
            allow_owned_profile,
            allow_fixture_direct_probe,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_pam_launch_plan(
        &self,
        request: &mut WorkerRequest,
        seat_reservation: &mut Option<(SeatReservationGuard,)>,
        cancel: &crate::AttemptCancelState,
        worker_id: &str,
        requested_seat: &str,
        transaction_generation: u64,
        transaction_attempt_id: u64,
        allow_owned_profile: bool,
        _allow_fixture_direct_probe: bool,
        requires_profile_capability: bool,
        requires_pending_lifecycle: bool,
    ) -> Result<Option<crate::i1c_owner::OwnedCapture>, SessionError> {
        Ok(if requires_pending_lifecycle {
            if let WorkerRequest::PamSession(request) = request {
                *request.transaction = crate::WorkerTransactionIdentity {
                    transaction_id: worker_id.to_owned(),
                    admission_attempt_id: transaction_attempt_id,
                    lifecycle_id: worker_id.to_owned(),
                    seat: requested_seat.to_owned(),
                    seat_generation: transaction_generation,
                    stage: crate::WORKER_TRANSACTION_STAGE_RESERVED.to_owned(),
                };
                if let Err(err) = bind_and_validate_pam_launch_plan(request, allow_owned_profile) {
                    let cancelled = cancel.is_cancellation_requested();
                    let outcome = rollback_reserved_seat(seat_reservation, cancel, cancelled);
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
                        let outcome = rollback_reserved_seat(seat_reservation, cancel, true);
                        return Err(map_cancel_recovery_error(outcome));
                    }
                    let Some(prepared) = cancel.take_pending_owner_selection() else {
                        let outcome = rollback_reserved_seat(seat_reservation, cancel, false);
                        return Err(if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                            SessionError::WorkerRecoveryIncomplete
                        } else {
                            SessionError::WorkerProtocolFailed
                        });
                    };
                    let binding = match crate::capability_transport::worker_binding(request) {
                        Ok(binding) => binding,
                        Err(_) => {
                            let outcome = rollback_reserved_seat(seat_reservation, cancel, false);
                            return Err(if matches!(outcome, crate::RecoveryOutcome::Indeterminate) {
                                SessionError::WorkerRecoveryIncomplete
                            } else {
                                SessionError::WorkerProtocolFailed
                            });
                        }
                    };
                    #[cfg(feature = "supervisor-test-fixtures")]
                    let owner_res = if _allow_fixture_direct_probe {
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
                            let outcome = rollback_reserved_seat(seat_reservation, cancel, cancelled);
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
        })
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
