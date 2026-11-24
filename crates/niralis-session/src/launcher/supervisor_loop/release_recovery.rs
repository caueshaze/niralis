use super::admission::RecoverySeatReceipt;
use super::*;
use tracing::info;

impl SupervisorLoopState {
    pub(super) fn recover_payload_entry(
        &mut self,
        mut entry: PendingWorkerLifecycle,
        status: ExitStatus,
        recovery: RecoverySeatReceipt,
    ) -> Result<(), SessionError> {
        let _ = self.persist_transition(
            &entry.record.seat,
            &entry.record.lifecycle_id,
            "emergency_recovery_started",
        );
        match SupervisorEmergencyRecoveryCoordinator::new(self.recovery_provider.as_ref())
            .recover(&mut entry.record, status)
        {
            outcome @ SupervisorEmergencyRecoveryOutcome::Recovered { .. } => {
                entry.record.state = SupervisorRecoveryState::Recovered { outcome };
                self.persist_resolve(&entry.record.seat, &entry.record.lifecycle_id)?;
                self.admission.release_after_a3_finalization(recovery)?;
                Ok(())
            }
            SupervisorEmergencyRecoveryOutcome::Quarantined { stage, reason } => {
                if matches!(reason, SupervisorRecoveryError::VtDisallocateBusy) {
                    let _ = self.persist_transition(
                        &entry.record.seat,
                        &entry.record.lifecycle_id,
                        "vt_disallocate_failed_busy",
                    );
                }
                entry.record.quarantine(stage, reason.clone());
                self.admission
                    .enter_quarantine_from_recovery(recovery, stage, reason)?;
                self.quarantined.push(entry.record);
                Err(SessionError::WorkerRecoveryIncomplete)
            }
        }
    }

    pub(super) fn recover_pre_payload_entry(
        &mut self,
        mut entry: PendingWorkerLifecycle,
        status: ExitStatus,
        recovery: RecoverySeatReceipt,
    ) -> Result<(), SessionError> {
        let previous_vt = match &entry.record.state {
            SupervisorRecoveryState::WorkerSpawned { previous_vt } => previous_vt.clone(),
            _ => {
                return self.quarantine_pre_payload(
                    entry,
                    EmergencyRecoveryStage::RecoveryRecordValidation,
                    SupervisorRecoveryError::InvalidRecord,
                    recovery,
                )
            }
        };
        info!(lifecycle_id = %entry.record.lifecycle_id, "starting emergency supervisor recovery before payload registration");
        match self.recovery_provider.recover_pre_payload(
            &entry.record.seat,
            entry.record.worker_pid,
            &entry.record.requested_username,
            &entry.record.session_name,
            &previous_vt,
        ) {
            Ok(pre_payload) => {
                info!(worker_pid = entry.record.worker_pid, worker_exit = %exit_status_label(status), logind_session_observed = pre_payload.logind_session_observed, "pre-payload worker recovery completed; PAM cleanup unavailable after worker death");
                entry.record.state = SupervisorRecoveryState::Recovered {
                    outcome: SupervisorEmergencyRecoveryOutcome::Recovered {
                        containment_proof:
                            SupervisorEmergencyContainmentProof::NoPayloadScopeWasRegistered {
                                worker_exit: exit_status_label(status),
                            },
                        logind_result: pre_payload.logind_result,
                        pam_status: PamEmergencyCleanupStatus::UnavailableAfterWorkerDeath,
                    },
                };
                self.admission.release_after_a3_finalization(recovery)?;
                Ok(())
            }
            Err(reason) => self.quarantine_pre_payload(
                entry,
                EmergencyRecoveryStage::LogindCleanup,
                reason,
                recovery,
            ),
        }
    }

    pub(super) fn quarantine_pre_payload(
        &mut self,
        mut entry: PendingWorkerLifecycle,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
        recovery: RecoverySeatReceipt,
    ) -> Result<(), SessionError> {
        entry.record.quarantine(stage, reason.clone());
        self.admission
            .enter_quarantine_from_recovery(recovery, stage, reason)?;
        self.quarantined.push(entry.record);
        Err(SessionError::WorkerRecoveryIncomplete)
    }
}
