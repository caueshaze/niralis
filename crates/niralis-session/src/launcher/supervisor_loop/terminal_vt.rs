use super::*;

impl SupervisorLoopState {
    pub(super) fn resolve_clean_worker_record(
        &mut self,
        seat: &str,
        worker_id: &str,
    ) -> Result<(), SessionError> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        let mut ledger = ledger.lock().map_err(|_| SessionError::WorkerIoFailed)?;
        if ledger
            .records
            .get(worker_id)
            .map(|record| record.seat.as_str())
            != Some(seat)
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        ledger
            .resolve_and_remove(worker_id)
            .map_err(|_| SessionError::WorkerIoFailed)
    }

    pub(super) fn accept_terminal_vt_intent(
        &mut self,
        seat: &str,
        worker_id: &str,
        worker_pid: u32,
        registration_nonce: &str,
        identity: &crate::PayloadScopeIdentity,
    ) -> Result<u64, SessionError> {
        let worker = self
            .children
            .iter_mut()
            .find(|worker| worker.worker_id == worker_id && worker.record.seat == seat)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        if worker.record.worker_pid != worker_pid
            || worker.registration_nonce != registration_nonce
            || worker.record.payload_identity() != Some(identity)
            || registration_nonce.is_empty()
            || registration_nonce.len() > 128
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let Some(ledger) = &self.ledger else {
            return Err(SessionError::WorkerIoFailed);
        };
        let mut ledger = ledger.lock().map_err(|_| SessionError::WorkerIoFailed)?;
        let record = ledger
            .records
            .get(worker_id)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        if record.seat != seat || record.worker_pid != worker_pid || record.state != "started" {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let attempt_id = record
            .sequence
            .checked_add(1)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        ledger
            .worker_vt_cleanup_intent(worker_id, attempt_id)
            .map_err(|_| SessionError::WorkerIoFailed)?;
        Ok(attempt_id)
    }

    pub(super) fn accept_terminal_vt_result(
        &mut self,
        seat: &str,
        worker_id: &str,
        worker_pid: u32,
        registration_nonce: &str,
        attempt_id: u64,
        result: crate::TerminalVtCleanupResult,
    ) -> Result<(), SessionError> {
        if registration_nonce.is_empty() || registration_nonce.len() > 128 {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let worker = self
            .children
            .iter_mut()
            .find(|worker| worker.worker_id == worker_id && worker.record.seat == seat)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        if worker.record.worker_pid != worker_pid || worker.registration_nonce != registration_nonce
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let crate::TerminalVtCleanupResult::Prepared { snapshot } = &result else {
            return Err(SessionError::WorkerProtocolFailed);
        };
        let SupervisorRecoveryState::Started { payload, .. } = &worker.record.state else {
            return Err(SessionError::WorkerProtocolFailed);
        };
        let expected_in_use = (snapshot.target_vt < u16::BITS)
            .then(|| snapshot.state_mask & (1_u16 << snapshot.target_vt) != 0);
        if snapshot.target_vt != payload.vt.number
            || snapshot.previous_vt != payload.vt.previous.number
            || snapshot.active_vt != payload.vt.previous.number
            || snapshot.target_is_foreground
            || snapshot.target_in_use != expected_in_use
            || snapshot.inspection_failures.len() > 8
            || snapshot.before_close.captured_at_boottime_ns > snapshot.target_closed_at_boottime_ns
            || snapshot.target_closed_at_boottime_ns > snapshot.captured_at_boottime_ns
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let Some(ledger) = &self.ledger else {
            return Err(SessionError::WorkerIoFailed);
        };
        let mut ledger = ledger.lock().map_err(|_| SessionError::WorkerIoFailed)?;
        let record = ledger
            .records
            .get(worker_id)
            .ok_or(SessionError::WorkerProtocolFailed)?;
        if record.seat != seat
            || !matches!(record.operation_ledger.vt_cleanup_prepare, DurableOperationState::IntentPersisted { attempt_id: id } if id == attempt_id)
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        ledger
            .worker_vt_cleanup_result(worker_id, attempt_id, result.clone())
            .map_err(|_| SessionError::WorkerIoFailed)?;
        worker.terminal_vt_reported_busy =
            matches!(&result, crate::TerminalVtCleanupResult::VtDisallocateBusy);
        worker.terminal_vt_prepared =
            matches!(&result, crate::TerminalVtCleanupResult::Prepared { .. });
        Ok(())
    }

    pub(super) fn finalize_prepared_terminal_vt(
        &mut self,
        seat: &str,
        worker_id: &str,
        identity: &SupervisorVtIdentity,
        worker_pid: u32,
        launcher_pid: u32,
    ) -> Result<(), SupervisorRecoveryError> {
        let Some(ledger) = &self.ledger else {
            return Err(SupervisorRecoveryError::InvalidRecord);
        };
        let attempt_id = {
            let mut ledger = ledger
                .lock()
                .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
            let record = ledger
                .records
                .get(worker_id)
                .ok_or(SupervisorRecoveryError::InvalidRecord)?;
            if record.seat != seat
                || !matches!(
                    record.operation_ledger.vt_cleanup_prepare,
                    DurableOperationState::Confirmed { .. }
                )
                || !matches!(
                    record.operation_ledger.vt_disallocate,
                    DurableOperationState::NotStarted
                )
                || record.vt_cleanup_snapshot.is_none()
            {
                return Err(SupervisorRecoveryError::InvalidRecord);
            }
            let attempt_id = record
                .sequence
                .checked_add(1)
                .ok_or(SupervisorRecoveryError::InvalidRecord)?;
            ledger
                .operation_intent(worker_id, "vt_disallocate", attempt_id)
                .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
            attempt_id
        };
        match self.recovery_provider.recover_vt(identity) {
            Ok(()) => ledger
                .lock()
                .map_err(|_| SupervisorRecoveryError::InvalidRecord)?
                .worker_vt_cleanup_result(
                    worker_id,
                    attempt_id,
                    crate::TerminalVtCleanupResult::Released,
                )
                .map_err(|_| SupervisorRecoveryError::InvalidRecord),
            Err(error) => {
                let provenance = inspect_vt_busy(
                    identity.number,
                    &[
                        VtKnownProcess {
                            pid: worker_pid,
                            starttime: None,
                        },
                        VtKnownProcess {
                            pid: launcher_pid,
                            starttime: None,
                        },
                    ],
                );
                let mut ledger = ledger
                    .lock()
                    .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
                if matches!(error, SupervisorRecoveryError::VtDisallocateBusy) {
                    ledger
                        .worker_vt_cleanup_result(
                            worker_id,
                            attempt_id,
                            crate::TerminalVtCleanupResult::VtDisallocateBusy,
                        )
                        .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
                    ledger
                        .record_vt_busy_provenance(worker_id, provenance.clone())
                        .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
                } else {
                    let errno = match error {
                        SupervisorRecoveryError::VtDisallocateFailed(errno)
                        | SupervisorRecoveryError::VtActivationFailed(errno)
                        | SupervisorRecoveryError::VtKernelRestoreFailed(errno)
                        | SupervisorRecoveryError::VtOpenFailed(errno) => errno,
                        _ => libc::EIO,
                    };
                    ledger
                        .operation_failed(worker_id, "vt_disallocate", attempt_id, errno)
                        .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
                    ledger
                        .record_vt_busy_provenance(worker_id, provenance)
                        .map_err(|_| SupervisorRecoveryError::InvalidRecord)?;
                }
                Err(error)
            }
        }
    }
}
