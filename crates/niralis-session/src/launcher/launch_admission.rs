impl WorkerSessionLauncher {
    #[allow(clippy::too_many_arguments)]
    fn reserve_launch_seat(
        &self,
        profile_handoff: &mut Option<
            crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
        >,
        cancel: &crate::AttemptCancelState,
        requested_seat: &str,
        worker_id: &str,
        requires_pending_lifecycle: bool,
        requires_profile_capability: bool,
    ) -> Result<Option<(SeatReservationGuard,)>, SessionError> {
        Ok(if requires_pending_lifecycle {
            let reserve_op = crate::next_cancel_operation_id();
            let begin_reserve = if requires_profile_capability {
                cancel.begin_reservation_with_executable(reserve_op)
            } else {
                cancel.begin_operation(reserve_op)
            };
            if begin_reserve.is_err() {
                if let Some(handoff) = profile_handoff.take() {
                    let outcome = self.rollback_unclaimed_profile_handoff(handoff, cancel);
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
                    let outcome = rollback_reserved_seat(&mut guard, cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                #[cfg(test)]
                fire_cancel_hook(&self.test_cancel_hooks.post_reserve);
                guard
            } else {
                let lease = match self.supervisor.reserve_seat_outcome(
                    requested_seat,
                    worker_id,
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
                    let outcome = rollback_reserved_seat(&mut guard, cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                if cancel.is_cancellation_requested() {
                    let outcome = rollback_reserved_seat(&mut guard, cancel, true);
                    return Err(map_cancel_recovery_error(outcome));
                }
                #[cfg(test)]
                fire_cancel_hook(&self.test_cancel_hooks.post_reserve);
                guard
            }
        } else {
            None
        })
    }
}
