impl SupervisorLoopState {
    pub(super) fn revalidate_prepared_scope(
        &self, seat: &str, worker_id: &str, process: (u32, u32, u64),
        identity: &crate::PayloadScopeIdentity, nonce: &str,
    ) -> Result<(), SessionError> {
        let (worker_pid, session_pid, attempt_id) = process;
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
