use super::*;

impl SupervisorLoopState {
    pub(super) fn handle_message(&mut self, message: WorkerSupervisorMessage) {
        match message {
            WorkerSupervisorMessage::ObserveSeat { seat, result } => {
                let _ = result.send(self.admission.observe(&seat));
            }
            WorkerSupervisorMessage::StartupCaptureState { result } => {
                let state = if self
                    .profile_capture_fences
                    .contains_key("<startup-quarantine>")
                {
                    niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked
                } else {
                    niralis_discovery::ProfileCaptureStartupState::Ready
                };
                let _ = result.send(state);
            }

            WorkerSupervisorMessage::ReserveProfile { binding, result } => {
                let outcome = self.reserve_profile_request(binding);
                let _ = result.send(outcome);
            }
            WorkerSupervisorMessage::AuthorizeProfileCapture { binding, result } => {
                let _ = result.send(self.authorize_profile_capture(&binding));
            }
            WorkerSupervisorMessage::ClaimProfileReservation { handoff, result } => {
                let _ = result.send(self.claim_profile_reservation(handoff));
            }
            WorkerSupervisorMessage::RollbackProfile {
                binding,
                proof,
                ticket,
                result,
            } => {
                let _ = result.send(self.rollback_profile_request(&binding, proof, ticket));
            }
            WorkerSupervisorMessage::QueryProfile { binding, result } => {
                let outcome = self.query_profile_request(&binding);
                let _ = result.send(outcome);
            }
            WorkerSupervisorMessage::ReserveSeat {
                capability_attempt,
                seat,
                lifecycle_id,
                result,
            } => {
                let outcome = self
                    .reserve_seat_with_capability(seat, lifecycle_id, capability_attempt)
                    .map(|lease| {
                        let transfer = Arc::new(Mutex::new(Some(lease)));
                        self.reservation_transfers.push(Arc::clone(&transfer));
                        transfer
                    });
                let _ = result.send(outcome);
            }
            WorkerSupervisorMessage::SeatGeneration { seat, result } => {
                let _ = result.send(self.admission.current_generation(&seat));
            }
            WorkerSupervisorMessage::CancelAdmission { lease } => {
                let _ = self.cancel_admission(lease);
            }
            WorkerSupervisorMessage::CancelAdmissionSync { lease, result } => {
                let _ = result.send(self.cancel_admission(lease));
            }
            WorkerSupervisorMessage::BeginPending {
                lease,
                worker_pid,
                launcher_pid,
                session,
                child,
                result,
            } => {
                let outcome = self
                    .begin_pending(lease, worker_pid, launcher_pid, session, child)
                    .map(|lease| {
                        let transfer = Arc::new(Mutex::new(Some(lease)));
                        self.pending_transfers.push(Arc::clone(&transfer));
                        transfer
                    });
                let _ = result.send(outcome);
            }
            WorkerSupervisorMessage::RecordPreparedScope {
                seat,
                worker_id,
                worker_pid,
                session_pid,
                identity,
                registration_nonce,
                result,
            } => {
                let _ = result.send(self.record_prepared_scope(
                    seat,
                    worker_id,
                    worker_pid,
                    session_pid,
                    identity,
                    registration_nonce,
                ));
            }
            WorkerSupervisorMessage::RevalidatePreparedScope {
                seat,
                worker_id,
                worker_pid,
                session_pid,
                attempt_id,
                identity,
                registration_nonce,
                result,
            } => {
                let _ = result.send(self.revalidate_prepared_scope(
                    &seat,
                    &worker_id,
                    (worker_pid, session_pid, attempt_id),
                    &identity,
                    &registration_nonce,
                ));
            }
            WorkerSupervisorMessage::MarkPayloadRegistered {
                seat,
                worker_id,
                worker_pid,
                result,
            } => {
                let _ = result.send(self.mark_payload_registered(&seat, &worker_id, worker_pid));
            }
            WorkerSupervisorMessage::BeginRelease { request, result } => {
                let _ = result.send(self.begin_release(request));
            }
            WorkerSupervisorMessage::CompleteRelease {
                token,
                verification,
                result,
            } => {
                let _ = result.send(self.complete_release(token, verification));
            }
            #[cfg(test)]
            WorkerSupervisorMessage::AbortPendingTracked { lease, result } => {
                let identity = lease.cleanup_identity();
                let outcome = self.abort_pending(lease, false, None);
                self.cleanup_results.insert(identity, outcome.clone());
                let _ = result.send(outcome);
            }
            WorkerSupervisorMessage::QueryPendingCleanup {
                identity,
                resume,
                result,
            } => {
                if resume && matches!(self.cleanup_results.get(&identity), Some(Err(_))) {
                    if let Some(index) = self.retained_reservations.iter().position(|lease| {
                        matches!(lease, admission::AdmissionRollbackLease::Pending(pending)
                            if pending.cleanup_identity() == identity)
                    }) {
                        let lease = self.retained_reservations.swap_remove(index);
                        if let admission::AdmissionRollbackLease::Pending(pending) = lease {
                            let outcome = self.abort_pending(pending, false, None);
                            self.cleanup_results.insert(identity.clone(), outcome);
                        }
                    }
                }
                let _ = result.send(self.cleanup_results.get(&identity).cloned());
            }
            WorkerSupervisorMessage::AbortPending {
                lease,
                expected_clean,
                worker_exit_status,
                result,
            } => {
                let _ = result.send(self.abort_pending(lease, expected_clean, worker_exit_status));
            }
            message @ WorkerSupervisorMessage::Register { .. } => {
                self.handle_registration_message(message)
            }
            WorkerSupervisorMessage::TerminalVtIntent {
                seat,
                worker_id,
                worker_pid,
                registration_nonce,
                identity,
                result,
            } => {
                let _ = result.send(self.accept_terminal_vt_intent(
                    &seat,
                    &worker_id,
                    worker_pid,
                    &registration_nonce,
                    &identity,
                ));
            }
            WorkerSupervisorMessage::TerminalVtResult {
                seat,
                worker_id,
                worker_pid,
                registration_nonce,
                attempt_id,
                result: terminal_result,
                acknowledged,
            } => {
                let _ = acknowledged.send(self.accept_terminal_vt_result(
                    &seat,
                    &worker_id,
                    worker_pid,
                    &registration_nonce,
                    attempt_id,
                    terminal_result,
                ));
            }
            WorkerSupervisorMessage::RecoveryAdmin { request, result } => {
                let _ = result.send(self.recovery_admin(request));
            }
            WorkerSupervisorMessage::Terminate {
                session,
                runtime_id,
                result,
            } => {
                let _ = result.send(self.terminate_running(session, runtime_id));
            }
            WorkerSupervisorMessage::Shutdown => unreachable!("run handles shutdown directly"),
        }
    }
}

include!("registration_message.rs");
