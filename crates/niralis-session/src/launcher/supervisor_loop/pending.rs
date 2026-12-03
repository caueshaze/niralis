use super::admission::{AdmissionLease, PendingLifecycleLease};
use super::pending_persistence::persist_new_record_to;
use super::*;
use tracing::warn;

impl SupervisorLoopState {
    pub(super) fn begin_pending(
        &mut self,
        lease: AdmissionLease,
        worker_pid: u32,
        launcher_pid: u32,
        session: StartedSession,
        child: Arc<Mutex<Child>>,
    ) -> Result<PendingLifecycleLease, (SessionError, crate::RecoveryOutcome)> {
        let worker_id = lease.lifecycle_id().to_owned();
        let seat = lease.seat().to_owned();
        let seat_generation = lease.generation();
        let capability_attempt = lease.capability_attempt();
        if worker_pid == 0
            || launcher_pid != std::process::id()
            || self
                .pending
                .iter()
                .any(|entry| entry.record.lifecycle_id == worker_id && entry.record.seat == seat)
        {
            let outcome = self.rollback_or_retain(lease);
            return Err((SessionError::SessionSeatUnavailable, outcome));
        }
        let recovery = self.recovery_admission_state(&seat);
        let (pending_lease, previous_vt) = match self.admission.promote(lease, recovery) {
            Ok(value) => value,
            Err((error, lease)) => {
                let outcome = self.rollback_or_retain(lease);
                return Err((error, outcome));
            }
        };
        self.pending.push(PendingWorkerLifecycle {
            capability_attempt,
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
        // A mock supervisor may intentionally run without a ledger. Its
        // successful no-op persistence must never authorize a capability.
        if self.pending[entry_index].capability_attempt && ledger.is_none() {
            return Err(SessionError::PersistentRecoveryUnavailable);
        }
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

    pub(super) fn revalidate_prepared_scope(
        &self, seat: &str, worker_id: &str, worker_pid: u32, session_pid: u32, attempt_id: u64,
        identity: &crate::PayloadScopeIdentity, nonce: &str,
    ) -> Result<(), SessionError> {
        let ledger = self.ledger.as_ref().ok_or(SessionError::PersistentRecoveryUnavailable)?;
        let entry = self.pending.iter().find(|entry| entry.capability_attempt
            && entry.record.seat == seat && entry.record.lifecycle_id == worker_id
            && entry.record.worker_pid == worker_pid && !entry.terminal_before_started)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        let store = self.precommit_store.as_ref().ok_or(SessionError::PersistentRecoveryUnavailable)?;
        store.lock().map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .verify_capability_retention(worker_id, seat, entry.record.seat_generation, attempt_id, worker_pid)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let SupervisorRecoveryState::PayloadPrepared { payload, registration_nonce } = &entry.record.state
            else { return Err(SessionError::WorkerProtocolFailed); };
        if registration_nonce != nonce || payload.boundary.identity() != identity
            || payload.boundary.leader_pid() != session_pid {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let ledger = ledger.lock().map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let durable = ledger.records.get(worker_id).ok_or(SessionError::PersistentRecoveryUnavailable)?;
        if durable.state != "payload_prepared" || durable.seat != seat
            || durable.seat_generation != entry.record.seat_generation || durable.worker_pid != worker_pid
            || durable.leader_pid != Some(session_pid) || durable.leader_starttime.is_none()
            || durable.leader_executable.is_none() || durable.control_group.is_none()
            || durable.object_path.is_none() || durable.object_path.as_deref() != payload.boundary.object_path()
            || durable.launcher_pid != std::process::id()
            || durable.logind_session_id.as_deref() != Some(identity.logind_session_id.as_str())
            || durable.payload_unit.as_deref() != Some(identity.unit_name.as_str())
            || durable.invocation_id.as_deref() != Some(identity.invocation_id.as_str())
            || durable.uid != identity.expected_uid
            || durable.control_group.as_deref() != payload.boundary.control_group()
        { return Err(SessionError::WorkerProtocolFailed); }
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let path = ledger.record_path(worker_id).map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path).map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        let metadata = file.metadata().map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > 1024 * 1024 {
            return Err(SessionError::PersistentRecoveryUnavailable);
        }
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        if bytes.len() > 1024 * 1024 { return Err(SessionError::PersistentRecoveryUnavailable); }
        let disk: PersistentRecoveryRecord = serde_json::from_slice(&bytes)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        if &disk != durable { return Err(SessionError::PersistentRecoveryUnavailable); }
        match crate::launcher::recovery::rehydrate_process_identity(
            session_pid, durable.leader_starttime, durable.leader_executable, durable.control_group.as_deref(),
        ) {
            crate::launcher::recovery::PersistedProcessIdentity::OriginalStillAlive { .. } => {},
            _ => return Err(SessionError::WorkerProtocolFailed),
        }
        payload.boundary.verify_direct_peer_lifecycle(session_pid, payload.target_gid, durable.leader_executable.ok_or(SessionError::WorkerProtocolFailed)?)
            .map_err(|_| SessionError::WorkerProtocolFailed)?;
        Ok(())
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
