impl WorkerSessionLauncher {
    fn begin_spawn_operation(
        &self,
        request: &WorkerRequest,
        seat_reservation: &mut Option<(SeatReservationGuard,)>,
        cancel: &crate::AttemptCancelState,
        requires_pending_lifecycle: bool,
    ) -> Result<(Option<crate::LoginRequestBinding>, u64), SessionError> {
        let connection_binding = match request {
            WorkerRequest::PamSession(request) => request.connection.clone(),
            WorkerRequest::PrepareSession { .. } => None,
        };
        let spawn_op = crate::next_cancel_operation_id();
        if requires_pending_lifecycle {
            if cancel.begin_spawn(spawn_op).is_err() {
                let outcome = rollback_reserved_seat(seat_reservation, cancel, true);
                return Err(map_cancel_recovery_error(outcome));
            }
        } else if cancel.begin_operation(spawn_op).is_err() {
            let _ = cancel.ensure_pre_admission();
            return Err(SessionError::LoginCancelled);
        }
        Ok((connection_binding, spawn_op))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_launch_attempt(
        &self,
        request: WorkerRequest,
        spawn_op: u64,
        seat_reservation: &mut Option<(SeatReservationGuard,)>,
        cancel: &crate::AttemptCancelState,
        requires_pending_lifecycle: bool,
    ) -> Result<WorkerAttempt, SessionError> {
        let attempt = match WorkerAttempt::spawn(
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
                    let outcome = rollback_reserved_seat(seat_reservation, cancel, cancelled);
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
        Ok(attempt)
    }

    fn complete_spawn_attempt(
        &self,
        attempt: &mut WorkerAttempt,
        seat_reservation: &mut Option<(SeatReservationGuard,)>,
        cancel: &crate::AttemptCancelState,
        spawn_op: u64,
        requires_pending_lifecycle: bool,
        abort_hook: crate::attempt_cancel::AbortHook,
    ) -> Result<Option<crate::attempt_cancel::AbortHook>, SessionError> {
        let (spawn_result, retained_hook) = if requires_pending_lifecycle {
            (cancel.complete_spawn(spawn_op, true, Some(abort_hook)), None)
        } else {
            (
                cancel.complete_operation(spawn_op, false).map(|()| {
                    if cancel.is_cancellation_requested() {
                        let _ = cancel.begin_recovery();
                        crate::AttemptCancelPhase::RecoveryInFlight
                    } else {
                        crate::AttemptCancelPhase::PreAdmission
                    }
                }),
                Some(abort_hook),
            )
        };
        match spawn_result {
            Ok(crate::AttemptCancelPhase::RecoveryInFlight)
            | Ok(crate::AttemptCancelPhase::RecoveryCompleted)
            | Err(_) => {
                if requires_pending_lifecycle {
                    return Err(abort_spawned_reserved_attempt(
                        attempt,
                        seat_reservation,
                        cancel,
                        true,
                    ));
                }
                return Err(abort_non_started_attempt(attempt, &mut None, &mut None, cancel));
            }
            Ok(_) => {}
        }
        Ok(retained_hook)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_login_transaction(
    attempt: &mut WorkerAttempt,
    seat_reservation: &mut Option<(SeatReservationGuard,)>,
    connection_binding: &mut Option<crate::LoginRequestBinding>,
    cancel: &crate::AttemptCancelState,
    worker_pid: u32,
    worker_id: &str,
    expected: &StartedSession,
    deadline: Instant,
    requires_pending_lifecycle: bool,
) -> Result<Option<login_transaction::SessionPreparationPermit>, SessionError> {
    Ok(if requires_pending_lifecycle {
            let lease = seat_reservation
                .as_mut()
                .expect("PAM launch seat reservation")
                .0
                .lease
                .take()
                .expect("seat reservation owns admission lease");
            let identity = connection_binding.take()
                .map(|binding| {
                    login_transaction::GreeterConnectionIdentity::from_binding(
                        binding,
                        worker_id.to_owned(),
                    )
                })
                .unwrap_or_else(|| {
                    login_transaction::GreeterConnectionIdentity::private(worker_id.to_owned())
                });
            let tx = login_transaction::LoginTransaction::from_admission(
                lease,
                identity,
                expected.session.id.clone(),
                deadline,
            );
            let backend = match tx.attach_backend(
                login_transaction::UnboundLocalLoginBackend::private(),
                login_transaction::ValidatedWorkerChannel::private(worker_id.to_owned(), worker_pid),
            ) {
                Ok(backend) => backend,
                Err(error) => {
                    let (error, mut transaction) = *error;
                    if let Ok(lease) = transaction.take_lease() {
                        assign_seat_reservation_lease(seat_reservation, lease);
                    }
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        attempt,
                        seat_reservation,
                        cancel,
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
                        assign_seat_reservation_lease(seat_reservation, lease);
                    }
                    let cancelled = cancel.is_cancellation_requested();
                    let cancel_err = abort_spawned_reserved_attempt(
                        attempt,
                        seat_reservation,
                        cancel,
                        cancelled,
                    );
                    return Err(if cancelled { cancel_err } else { error });
                }
            };
            let prepared = authenticated.prepare();
            if !prepared.validate_expected(worker_id, &expected.session.id) {
                let error = if prepared.persistence_failed() {
                    SessionError::PersistentRecoveryUnavailable
                } else {
                    SessionError::WorkerProtocolFailed
                };
                if let Ok((_, lease)) = prepared.take_admission_lease() {
                    assign_seat_reservation_lease(seat_reservation, lease);
                }
                let cancelled = cancel.is_cancellation_requested();
                let cancel_err = abort_spawned_reserved_attempt(
                    attempt,
                    seat_reservation,
                    cancel,
                    cancelled,
                );
                return Err(if cancelled { cancel_err } else { error });
            }
            Some(prepared)
        } else {
            None
        })
}
