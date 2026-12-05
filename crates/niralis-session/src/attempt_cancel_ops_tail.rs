impl AttemptCancelState {
    pub fn ensure_pre_admission(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.phase == AttemptCancelPhase::CancelAccepted && x.operation.is_none() {
            x.worker_abort = None;
            x.pam_abort = None;
            x.phase = if !x.effect_active
                && !x.arbiter_reservation_active
                && !x.remote_executable_unconfirmed
            {
                AttemptCancelPhase::RecoveryCompleted
            } else {
                AttemptCancelPhase::RecoveryInFlight
            };
            return Err(AttemptCancelError::Terminal);
        }
        if terminal(x.phase) || is_cancel_active(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::PreAdmission || x.operation.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        Ok(())
    }

    pub fn begin_operation(&self, operation: u64) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) || is_cancel_active(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if (x.pending_executable.is_some()
            && matches!(
                x.phase,
                AttemptCancelPhase::PreAdmission | AttemptCancelPhase::AdmittingReserved
            ))
            || x.operation.is_some()
            || !matches!(
                x.phase,
                AttemptCancelPhase::PreAdmission
                    | AttemptCancelPhase::AdmittingReserved
                    | AttemptCancelPhase::PayloadPreparationInFlight
            )
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = Some(operation);
        if x.phase == AttemptCancelPhase::PreAdmission {
            x.phase = AttemptCancelPhase::ReserveInFlight;
        }
        Ok(())
    }

    pub fn complete_operation(
        &self,
        operation: u64,
        effect_created: bool,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        x.operation = None;
        if effect_created {
            x.effect_active = true;
        }
        x.phase = if x.phase == AttemptCancelPhase::CancelAccepted || is_cancel_active(x.phase) {
            if effect_created
                || x.effect_active
                || x.arbiter_reservation_active
                || x.remote_executable_unconfirmed
            {
                AttemptCancelPhase::RecoveryInFlight
            } else {
                AttemptCancelPhase::RecoveryCompleted
            }
        } else if x.phase == AttemptCancelPhase::PayloadPreparationInFlight {
            AttemptCancelPhase::PayloadPreparationInFlight
        } else if effect_created || x.effect_active {
            AttemptCancelPhase::AdmittingReserved
        } else {
            AttemptCancelPhase::PreAdmission
        };
        Ok(())
    }

    pub fn fail_operation_indeterminate(&self, operation: u64) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        x.operation = None;
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::RecoveryIndeterminate;
        Ok(())
    }

    pub fn begin_spawn(&self, operation: u64) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if is_cancel_active(x.phase) {
            x.phase = AttemptCancelPhase::RecoveryInFlight;
            return Err(AttemptCancelError::Terminal);
        }
        if x.operation.is_some() || x.phase != AttemptCancelPhase::AdmittingReserved {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = Some(operation);
        x.phase = AttemptCancelPhase::SpawnInFlight;
        Ok(())
    }

    pub fn complete_spawn(
        &self,
        operation: u64,
        effect_created: bool,
        worker_abort: Option<AbortHook>,
    ) -> Result<AttemptCancelPhase, AttemptCancelError> {
        let (phase, fire_abort) = {
            let mut x = self
                .inner
                .lock()
                .map_err(|_| AttemptCancelError::Terminal)?;
            if x.operation != Some(operation) {
                return Err(AttemptCancelError::IdentityMismatch);
            }
            x.operation = None;
            if effect_created {
                x.effect_active = true;
                x.worker_abort = worker_abort;
            }
            let fire_abort = if is_cancel_active(x.phase) {
                x.phase = if effect_created || x.effect_active || x.remote_executable_unconfirmed {
                    AttemptCancelPhase::RecoveryInFlight
                } else {
                    AttemptCancelPhase::RecoveryCompleted
                };
                x.worker_abort.take()
            } else if effect_created {
                x.phase = AttemptCancelPhase::PayloadPreparationInFlight;
                None
            } else {
                x.phase = if x.effect_active {
                    AttemptCancelPhase::AdmittingReserved
                } else {
                    AttemptCancelPhase::PreAdmission
                };
                None
            };
            (x.phase, fire_abort)
        };
        if let Some(abort) = fire_abort {
            abort();
        }
        Ok(phase)
    }

    pub fn set_pam_abort_hook(&self, hook: Option<AbortHook>) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase)
            || is_cancel_active(x.phase)
            || matches!(
                x.phase,
                AttemptCancelPhase::CommitAuthorized | AttemptCancelPhase::Committed
            )
        {
            return Err(AttemptCancelError::Terminal);
        }
        x.pam_abort = hook;
        Ok(())
    }
}
