use super::admission::{AdmissionRollbackLease, PendingLifecycleLease};
use super::*;
use tracing::warn;

impl SupervisorLoopState {
    pub(super) fn begin_release(
        &mut self,
        request: ReleaseRequest,
    ) -> Result<ReleaseToken, SessionError> {
        let entry = self
            .pending
            .iter_mut()
            .find(|entry| {
                entry.record.seat == request.seat
                    && entry.record.lifecycle_id == request.worker_id
                    && entry.record.worker_pid == request.worker_pid
            })
            .filter(|entry| {
                !entry.terminal_before_started
                    && entry.record.payload_identity() == Some(&request.identity)
                    && registration_nonce(&entry.record) == Some(request.registration_nonce.as_str())
                    && (matches!(&entry.release, PendingReleaseState::NotRequested)
                        || matches!(&entry.release, PendingReleaseState::Requested { nonce } if nonce == &request.release_nonce))
            })
            .ok_or(SessionError::WorkerProtocolFailed)?;
        entry.release = PendingReleaseState::Requested {
            nonce: request.release_nonce.clone(),
        };
        entry.generation = entry.generation.wrapping_add(1);
        Ok(ReleaseToken {
            seat: request.seat,
            worker_id: request.worker_id,
            worker_pid: request.worker_pid,
            registration_nonce: request.registration_nonce,
            release_nonce: request.release_nonce,
            identity: request.identity,
            generation: entry.generation,
        })
    }

    pub(super) fn complete_release(
        &mut self,
        token: ReleaseToken,
        verification: crate::ScopeReleaseVerification,
    ) -> Result<(), SessionError> {
        let entry = self
            .pending
            .iter_mut()
            .find(|entry| {
                entry.record.seat == token.seat
                    && entry.record.lifecycle_id == token.worker_id
                    && entry.record.worker_pid == token.worker_pid
                    && entry.generation == token.generation
                    && entry.record.payload_identity() == Some(&token.identity)
                    && registration_nonce(&entry.record) == Some(token.registration_nonce.as_str())
                    && matches!(&entry.release, PendingReleaseState::Requested { nonce } if nonce == &token.release_nonce)
            })
            .ok_or(SessionError::WorkerProtocolFailed)?;
        match verification {
            crate::ScopeReleaseVerification::Released => {
                let state = entry.record.take_state_for_transition();
                let payload = match state {
                    SupervisorRecoveryState::PayloadPrepared { payload, .. }
                    | SupervisorRecoveryState::PayloadRegistered { payload, .. } => payload,
                    state => {
                        entry.record.state = state;
                        return Err(SessionError::WorkerProtocolFailed);
                    }
                };
                entry.record.state = SupervisorRecoveryState::PayloadReleased { payload };
                self.persist_transition(
                    &token.seat,
                    &token.worker_id,
                    "payload_boundary_proven_empty",
                )?;
                Ok(())
            }
            crate::ScopeReleaseVerification::RecoveryRequired(reason) => {
                entry.release = PendingReleaseState::RecoveryRequired(reason);
                entry.terminal_before_started = true;
                Ok(())
            }
        }
    }

    pub(super) fn abort_pending(
        &mut self,
        lease: PendingLifecycleLease,
        expected_clean: bool,
        worker_exit_status: Option<ExitStatus>,
    ) -> Result<(), SessionError> {
        let worker_id = lease.lifecycle_id().to_owned();
        let seat = lease.seat().to_owned();
        if !self.admission.matches_pending(&lease) {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let Some(index) = self
            .pending
            .iter()
            .position(|entry| entry.record.seat == seat && entry.record.lifecycle_id == worker_id)
        else {
            // A missing lifecycle record is not proof that the worker or its
            // descendants are gone. Leave the pending admission blocked and
            // retain its unique authority for later reconciliation.
            self.retained_reservations
                .push(AdmissionRollbackLease::Pending(lease));
            return Err(SessionError::SessionSeatUnavailable);
        };
        // Keep the record owned by the supervisor until the worker has
        // actually been observed and reaped. A failed reap is indeterminate.
        let status = match worker_exit_status
            .map(Ok)
            .unwrap_or_else(|| reap_pending_worker(&self.pending[index].child))
        {
            Ok(status) => status,
            Err(error) => {
                self.retained_reservations
                    .push(AdmissionRollbackLease::Pending(lease));
                return Err(error);
            }
        };
        let mut entry = self.pending.swap_remove(index);
        if let PendingReleaseState::RecoveryRequired(reason) = &entry.release {
            warn!(
                ?reason,
                worker_id, "pre-Started release verification requires supervisor recovery"
            );
        }
        let expected_cleanup_verified = expected_clean
            && if entry.record.payload_identity().is_none() {
                true
            } else {
                finalize_expected_prestarted_exit(
                    &mut entry.record,
                    status,
                    self.recovery_provider.as_ref(),
                )
                .is_ok()
            };
        if expected_cleanup_verified {
            if entry.record.payload_identity().is_some() {
                self.persist_resolve(&seat, &worker_id)?;
            }
            self.admission
                .cancel(AdmissionRollbackLease::Pending(lease))?;
            self.profile_capture_fences.remove(&worker_id);
            return Ok(());
        }
        let result = if entry.record.payload_identity().is_some() {
            warn!(worker_id, status = %exit_status_label(status), "worker died with supervisor-owned payload recovery record retained");
            let classification = mark_worker_exited_unexpectedly(&mut entry.record, status);
            let recovery = self.admission.pending_recovery(
                lease,
                entry.record.phase_name(),
                classification,
            )?;
            self.recover_payload_entry(entry, status, recovery)
        } else {
            let recovery = self.admission.pending_recovery(
                lease,
                entry.record.phase_name(),
                WorkerExitClassification::UnexpectedExitBeforeStarted,
            )?;
            self.recover_pre_payload_entry(entry, status, recovery)
        };
        if result.is_ok() {
            self.profile_capture_fences.remove(&worker_id);
        }
        result
    }
}
