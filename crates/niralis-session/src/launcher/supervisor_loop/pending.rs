use super::admission::{AdmissionLease, AdmissionRollbackLease, PendingLifecycleLease};
use super::pending_persistence::persist_new_record_to;
use super::*;
use tracing::warn;

impl SupervisorLoopState {
    pub(super) fn reserve_seat(
        &mut self,
        seat: String,
        lifecycle_id: String,
    ) -> Result<AdmissionLease, SessionError> {
        if seat.is_empty() {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let previous_vt = self
            .recovery_provider
            .capture_previous_vt(&seat)
            .map_err(|_| SessionError::WorkerIoFailed)?;
        let recovery = self.recovery_admission_state(&seat);
        let mut lease =
            self.admission
                .reserve(&seat, lifecycle_id.clone(), recovery, previous_vt)?;
        if let Some(store) = &self.precommit_store {
            let binding = store
                .lock()
                .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
                .create_reserved(
                    &lifecycle_id,
                    lease.attempt_id(),
                    lease.seat(),
                    lease.generation(),
                )
                .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
            lease.attach_precommit_runtime(binding, store.clone())?;
        }
        Ok(lease)
    }

    pub(super) fn cancel_admission(
        &mut self,
        lease: AdmissionRollbackLease,
    ) -> Result<(), SessionError> {
        self.admission.cancel(lease)
    }

    pub(super) fn begin_pending(
        &mut self,
        lease: AdmissionLease,
        worker_pid: u32,
        launcher_pid: u32,
        session: StartedSession,
        child: Arc<Mutex<Child>>,
    ) -> Result<PendingLifecycleLease, SessionError> {
        let worker_id = lease.lifecycle_id().to_owned();
        let seat = lease.seat().to_owned();
        let seat_generation = lease.generation();
        if worker_pid == 0
            || launcher_pid != std::process::id()
            || self
                .pending
                .iter()
                .any(|entry| entry.record.lifecycle_id == worker_id && entry.record.seat == seat)
        {
            let _ = self
                .admission
                .cancel(AdmissionRollbackLease::Reserved(lease));
            return Err(SessionError::SessionSeatUnavailable);
        }
        let recovery = self.recovery_admission_state(&seat);
        let (pending_lease, previous_vt) = match self.admission.promote(lease, recovery) {
            Ok(value) => value,
            Err((error, lease)) => {
                let _ = self
                    .admission
                    .cancel(AdmissionRollbackLease::Reserved(lease));
                return Err(error);
            }
        };
        self.pending.push(PendingWorkerLifecycle {
            record: SupervisorSessionRecoveryRecord::worker_spawned(
                worker_id,
                seat,
                seat_generation,
                worker_pid,
                launcher_pid,
                &session,
                previous_vt,
            ),
            child,
            release: PendingReleaseState::NotRequested,
            generation: 0,
            terminal_before_started: false,
        });
        Ok(pending_lease)
    }

    pub(super) fn record_prepared_scope(
        &mut self,
        seat: String,
        worker_id: String,
        worker_pid: u32,
        session_pid: u32,
        identity: crate::PayloadScopeIdentity,
        registration_nonce: String,
    ) -> Result<(), SessionError> {
        let ledger = self.ledger.clone();
        let entry_index = self
            .pending
            .iter()
            .position(|entry| {
                entry.record.seat == seat
                    && entry.record.lifecycle_id == worker_id
                    && entry.record.worker_pid == worker_pid
            })
            .ok_or(SessionError::WorkerProtocolFailed)?;
        let (launcher_pid, previous_vt, requested_username, session_name) = {
            let entry = &mut self.pending[entry_index];
            if entry.terminal_before_started
                || !matches!(entry.release, PendingReleaseState::NotRequested)
                || registration_nonce.is_empty()
                || registration_nonce.len() > 128
            {
                return Err(SessionError::WorkerProtocolFailed);
            }
            let state = entry.record.take_state_for_transition();
            let SupervisorRecoveryState::WorkerSpawned { previous_vt } = state else {
                entry.record.state = state;
                return Err(SessionError::WorkerProtocolFailed);
            };
            (
                entry.record.launcher_pid,
                previous_vt,
                entry.record.requested_username.clone(),
                entry.record.session_name.clone(),
            )
        };
        let prepared = self.recovery_provider.prepare_payload(
            &seat,
            &identity,
            session_pid,
            worker_pid,
            launcher_pid,
            &previous_vt,
        );
        let prepared = match prepared {
            Ok(mut payload) => {
                let context = self
                    .admission
                    .validate_prepared_vt(&seat, &worker_id, payload.vt.number)
                    .map_err(|_| SessionError::WorkerProtocolFailed)?;
                payload.vt.execution_context = Some(context);
                payload
            }
            Err(error) => {
                warn!(
                    ?error,
                    worker_id, "supervisor payload preparation failed before acknowledgement"
                );
                let entry = &mut self.pending[entry_index];
                entry.record.state = SupervisorRecoveryState::Quarantined {
                    stage: EmergencyRecoveryStage::PayloadIdentityValidation,
                    reason: SupervisorRecoveryError::InvalidPayloadIdentity,
                    retained_identity: SupervisorRetainedRecoveryIdentity::PrePayload {
                        previous_vt,
                    },
                };
                entry.terminal_before_started = true;
                let _ = self.admission.quarantine_pending_lifecycle(
                    entry.record.seat.as_str(),
                    &worker_id,
                    EmergencyRecoveryStage::PayloadIdentityValidation,
                    SupervisorRecoveryError::InvalidPayloadIdentity,
                );
                return Err(SessionError::WorkerProtocolFailed);
            }
        };
        let entry = &mut self.pending[entry_index];
        {
            let payload = prepared;
            let durable = PersistentRecoveryRecord::prepared(
                &entry.record.lifecycle_id,
                worker_pid,
                launcher_pid,
                &requested_username,
                &session_name,
                entry.record.seat_generation,
                &previous_vt,
                &payload,
            )
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
            persist_new_record_to(&ledger, durable)?;
            entry.record.state = SupervisorRecoveryState::PayloadPrepared {
                payload,
                registration_nonce,
            };
            entry.generation = entry.generation.wrapping_add(1);
            Ok(())
        }
    }

    pub(super) fn mark_payload_registered(
        &mut self,
        seat: &str,
        worker_id: &str,
        worker_pid: u32,
    ) -> Result<(), SessionError> {
        let entry = self
            .pending
            .iter_mut()
            .find(|entry| {
                entry.record.seat == seat
                    && entry.record.lifecycle_id == worker_id
                    && entry.record.worker_pid == worker_pid
            })
            .ok_or(SessionError::WorkerProtocolFailed)?;
        let state = entry.record.take_state_for_transition();
        match state {
            SupervisorRecoveryState::PayloadPrepared {
                payload,
                registration_nonce,
            } => {
                entry.record.state = SupervisorRecoveryState::PayloadRegistered {
                    payload,
                    registration_nonce,
                };
                self.persist_transition(seat, worker_id, "payload_registered")?;
                Ok(())
            }
            state => {
                entry.record.state = state;
                Err(SessionError::WorkerProtocolFailed)
            }
        }
    }
}
