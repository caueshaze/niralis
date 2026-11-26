impl SupervisorLoopState {
    pub(super) fn finish_exited_worker(&mut self, index: usize, status: ExitStatus) {
        let mut worker = self.children.swap_remove(index);
        if worker.terminal_vt_reported_busy {
            info!(worker_id = %worker.worker_id, "worker reported durable VT EBUSY; preserving quarantine without emergency recovery");
            let _ = self.admission.enter_quarantine_from_running(
                worker.admission,
                EmergencyRecoveryStage::VtRecovery,
                SupervisorRecoveryError::VtDisallocateBusy,
            );
            self.quarantined.push(worker.record);
            return;
        }
        if worker.terminal_vt_prepared && status.success() {
            let identity = record_vt_identity(&worker.record);
            let resources_gone = finalize_clean_worker_exit(
                &mut worker.record,
                status,
                self.recovery_provider.as_ref(),
            );
            let result = resources_gone.and_then(|proof| {
                debug!(
                    worker_pid = proof.worker_pid,
                    unit = %proof.boundary.unit_name,
                    invocation_id = %proof.boundary.invocation_id,
                    logind_session_id = %proof.logind_session_id,
                    logind_object_path = %proof.logind_object_path,
                    "session resources gone proof established before VT finalization"
                );
                if !proof.worker_reaped || proof.worker_pid != worker.record.worker_pid {
                    return Err(SupervisorRecoveryError::InvalidRecord);
                }
                identity
                    .ok_or(SupervisorRecoveryError::InvalidRecord)
                    .and_then(|identity| {
                        self.finalize_prepared_terminal_vt(
                            &worker.record.seat,
                            &worker.record.lifecycle_id,
                            &identity,
                            worker.record.worker_pid,
                            worker.record.launcher_pid,
                        )
                    })
            });
            if result.is_ok()
                && self
                    .resolve_clean_worker_record(&worker.record.seat, &worker.record.lifecycle_id)
                    .is_ok()
            {
                match self
                    .admission
                    .release_running_after_a3_finalization(worker.admission)
                {
                    Ok(super::admission::ReleaseOutcome::FreePublished { .. }) => {}
                    Ok(super::admission::ReleaseOutcome::SeatAbsent {
                        seat,
                        lifecycle_id,
                        seat_generation,
                    }) => warn!(
                        seat = %seat,
                        lifecycle_id = %lifecycle_id,
                        seat_generation,
                        "normal logout finalized but seat is absent; Free was not published"
                    ),
                    Err(error) => warn!(
                        seat = %worker.record.seat,
                        lifecycle_id = %worker.record.lifecycle_id,
                        seat_generation = worker.record.seat_generation,
                        ?error,
                        "normal logout finalized but seat release was rejected"
                    ),
                }
                return;
            }
            let reason = result.err().unwrap_or(SupervisorRecoveryError::InvalidRecord);
            warn!(worker_id = %worker.worker_id, ?reason, "prepared VT finalization failed; preserving quarantine");
            worker
                .record
                .quarantine(EmergencyRecoveryStage::VtRecovery, reason.clone());
            let _ = self.admission.enter_quarantine_from_running(
                worker.admission,
                EmergencyRecoveryStage::VtRecovery,
                reason,
            );
            self.quarantined.push(worker.record);
            return;
        }
        warn!(worker_pid = worker.record.worker_pid, status = %exit_status_label(status), phase = worker.record.phase_name(), session = %worker.record.session_name, username = %worker.record.requested_username, "session worker exited unexpectedly");
        let classification = mark_worker_exited_unexpectedly(&mut worker.record, status);
        let _ = self.persist_transition(&worker.record.seat, &worker.record.lifecycle_id, "worker_exited_unexpectedly");
        let recovery_receipt = match self.admission.enter_recovery(
            worker.admission,
            worker.record.phase_name(),
            classification,
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                warn!(?error, "running seat receipt rejected during recovery");
                return;
            }
        };
        match SupervisorEmergencyRecoveryCoordinator::new(self.recovery_provider.as_ref())
            .recover(&mut worker.record, status)
        {
            outcome @ SupervisorEmergencyRecoveryOutcome::Recovered { .. } => {
                worker.record.state = SupervisorRecoveryState::Recovered { outcome };
                let _ = self
                    .admission
                    .release_after_a3_finalization(recovery_receipt);
            }
            SupervisorEmergencyRecoveryOutcome::Quarantined { stage, reason } => {
                if matches!(reason, SupervisorRecoveryError::VtDisallocateBusy) {
                    let _ = self.persist_transition(
                        &worker.record.seat,
                        &worker.record.lifecycle_id,
                        "vt_disallocate_failed_busy",
                    );
                }
                worker.record.quarantine(stage, reason.clone());
                let _ = self.admission.enter_quarantine_from_recovery(
                    recovery_receipt,
                    stage,
                    reason,
                );
                self.quarantined.push(worker.record);
            }
        }
    }
}
