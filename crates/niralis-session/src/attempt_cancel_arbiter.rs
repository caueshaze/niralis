impl AttemptCancelState {
    pub fn complete_arbiter_reservation(
        &self,
        operation: u64,
    ) -> Result<AttemptCancelPhase, AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        if x.arbiter_reservation_active || x.effect_active || terminal(x.phase) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = None;
        x.arbiter_reservation_active = true;
        x.phase = if is_cancel_active(x.phase) {
            AttemptCancelPhase::RecoveryInFlight
        } else {
            AttemptCancelPhase::PreAdmission
        };
        Ok(x.phase)
    }

    pub fn finish_arbiter_rollback(
        &self,
        cancelled: bool,
        outcome: RecoveryOutcome,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() || !x.arbiter_reservation_active || x.effect_active {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if terminal(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        let clean = outcome == RecoveryOutcome::Completed && !x.remote_executable_unconfirmed;
        if clean {
            x.arbiter_reservation_active = false;
        }
        discard_pending_executable(&mut x);
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = if !clean {
            AttemptCancelPhase::RecoveryIndeterminate
        } else if cancelled || is_cancel_active(x.phase) {
            AttemptCancelPhase::RecoveryCompleted
        } else {
            AttemptCancelPhase::RecoveryFailed
        };
        Ok(())
    }

    pub(crate) fn complete_arbiter_reservation_handoff(
        &self,
        operation: u64,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        if !x.arbiter_reservation_active || terminal(x.phase) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = None;
        x.arbiter_reservation_active = false;
        x.effect_active = true;
        x.phase = if is_cancel_active(x.phase) {
            AttemptCancelPhase::RecoveryInFlight
        } else {
            AttemptCancelPhase::AdmittingReserved
        };
        Ok(())
    }

    pub(crate) fn matches_bound_profile_contract(
        &self,
        contract: &crate::TrustedProfileExecContract,
    ) -> bool {
        let selection = {
            let Ok(x) = self.inner.lock() else {
                return false;
            };
            if terminal(x.phase) || is_cancel_active(x.phase) || x.operation.is_some() {
                return false;
            }
            let Some(selection) = x
                .pending_executable
                .as_ref()
                .filter(|p| !p.sent)
                .and_then(|p| p.selection.clone())
                .or_else(|| x.pending_owner_selection.clone())
            else {
                return false;
            };
            selection
        };
        let Ok(_permit) = selection.lock_active_authority() else {
            return false;
        };
        let Some(profile) = selection.profile() else {
            return false;
        };
        if selection.launch_mode() != niralis_discovery::LaunchMode::TrustedProfile
            || selection.authority_id().as_u128() != contract.authority_id
            || selection.catalog_generation().as_u64() != contract.catalog_generation
            || selection.session_id().as_u128() != contract.session_id
            || *selection.desktop_entry_digest() != contract.desktop_entry_digest
            || profile.id() != contract.profile_id
            || profile.version() != contract.profile_version
            || *profile.digest() != contract.profile_digest
            || *profile.executable_digest() != contract.executable_digest
            || profile.executable_identity().device != contract.executable_identity.device
            || profile.executable_identity().inode != contract.executable_identity.inode
            || profile.executable_identity().size != contract.executable_identity.size
            || profile.executable_identity().modified_ns != contract.executable_identity.modified_ns
        {
            return false;
        }
        let Ok(x) = self.inner.lock() else {
            return false;
        };
        !terminal(x.phase)
            && !is_cancel_active(x.phase)
            && x.operation.is_none()
            && (x
                .pending_executable
                .as_ref()
                .is_some_and(|p| !p.sent && p.selection.as_ref() == Some(&selection))
                || x.pending_owner_selection.as_ref() == Some(&selection))
    }
}
