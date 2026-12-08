impl AttemptCancelState {
    pub fn complete_prepared_owner_selection(
        &self,
        operation: u64,
        selection: niralis_discovery::PreparedSessionLaunch,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        if x.phase == AttemptCancelPhase::CancelAccepted {
            x.operation = None;
            x.phase = if x.effect_active
                || x.arbiter_reservation_active
                || x.remote_executable_unconfirmed
            {
                AttemptCancelPhase::RecoveryInFlight
            } else {
                AttemptCancelPhase::RecoveryCompleted
            };
            return Err(AttemptCancelError::Terminal);
        }
        if !matches!(
            x.phase,
            AttemptCancelPhase::ReserveInFlight | AttemptCancelPhase::AdmittingReserved
        ) || x.pending_executable.is_some()
            || x.pending_owner_selection.is_some()
            || x.executable_capture_disallowed
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.pending_owner_selection = Some(selection);
        x.operation = None;
        x.phase = if x.effect_active {
            AttemptCancelPhase::AdmittingReserved
        } else {
            AttemptCancelPhase::PreAdmission
        };
        Ok(())
    }

    pub fn has_prepared_owner_selection(
        &self,
        prepared: &niralis_discovery::PreparedSessionLaunch,
    ) -> bool {
        let Ok(_permit) = prepared.lock_active_authority() else {
            return false;
        };
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        !terminal(inner.phase)
            && !is_cancel_active(inner.phase)
            && inner.operation.is_none()
            && inner.pending_owner_selection.as_ref() == Some(prepared)
    }

    pub(crate) fn has_any_owner_selection(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|x| x.pending_owner_selection.is_some())
    }

    pub(crate) fn take_pending_owner_selection(
        &self,
    ) -> Option<niralis_discovery::PreparedSessionLaunch> {
        self.inner
            .lock()
            .ok()
            .and_then(|mut x| x.pending_owner_selection.take())
    }

    pub(crate) fn begin_owner_transfer(&self, owner:&crate::i1c_owner::OwnedCapture, pid:u32)
        -> Result<crate::launcher::CapabilityDisposalBinding, AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.phase != AttemptCancelPhase::PayloadPreparationInFlight
            || x.operation.is_some()
            || x.pending_executable.is_some()
            || x.pending_owner_selection.is_some()
            || x.remote_executable_unconfirmed || x.direct_executable_unconfirmed
            || pid == 0 || owner.binding() == [0;32] || owner.verity_digest() == [0;32] {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.direct_disposal_binding = Some(DirectCapabilityBinding {
            binding:owner.binding(),verity_digest:owner.verity_digest(),probe_pid:pid,
        });
        x.direct_executable_unconfirmed = true;
        x.remote_executable_unconfirmed = true;
        Ok(crate::launcher::CapabilityDisposalBinding::from_owner(owner,pid))
    }

    /// Commit transition after the worker reports Started for an owned-capture
    /// profile launch. Keeps transferred capability uncertain until registration.
    pub(crate) fn begin_owned_probe_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.pending_executable.is_some()
            || x.pending_owner_selection.is_some()
            || x.operation.is_some()
            || x.arbiter_reservation_active
            || !x.remote_executable_unconfirmed
            || !x.direct_executable_unconfirmed
            || !matches!(
                x.phase,
                AttemptCancelPhase::PreAdmission | AttemptCancelPhase::PayloadPreparationInFlight
            )
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::CommitAuthorized;
        Ok(())
    }

    /// Called only after successful supervisor registration; transfers
    /// session lifecycle responsibility, distinct from rollback disposal.
    pub(crate) fn complete_owned_probe_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some()
            || x.pending_executable.is_some()
            || x.pending_owner_selection.is_some()
            || !x.remote_executable_unconfirmed
            || !x.direct_executable_unconfirmed
            || x.phase != AttemptCancelPhase::CommitAuthorized
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.remote_executable_unconfirmed = false;
        x.direct_executable_unconfirmed = false;
        x.direct_disposal_binding = None;
        x.phase = AttemptCancelPhase::Committed;
        Ok(())
    }
}
