impl AttemptCancelState {
    pub fn authorize_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.pending_executable.is_some()
            || x.arbiter_reservation_active
            || x.remote_executable_unconfirmed
            || terminal(x.phase)
            || is_cancel_active(x.phase)
            || x.operation.is_some()
        {
            return Err(AttemptCancelError::Terminal);
        }
        if !matches!(
            x.phase,
            AttemptCancelPhase::PreAdmission | AttemptCancelPhase::PayloadPreparationInFlight
        ) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::Committed;
        Ok(())
    }

    pub fn begin_recovery(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if terminal(x.phase) || x.phase == AttemptCancelPhase::CommitAuthorized {
            return Err(AttemptCancelError::Terminal);
        }
        discard_pending_executable(&mut x);
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::RecoveryInFlight;
        Ok(())
    }

    pub fn begin_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.pending_executable.is_some() || x.operation.is_some() || x.arbiter_reservation_active || x.remote_executable_unconfirmed {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if terminal(x.phase) || x.phase == AttemptCancelPhase::CommitAuthorized {
            return Err(AttemptCancelError::Terminal);
        }
        if is_cancel_active(x.phase) {
            if !x.effect_active && x.phase == AttemptCancelPhase::CancelAccepted {
                x.phase = AttemptCancelPhase::RecoveryCompleted;
            } else {
                x.phase = AttemptCancelPhase::RecoveryInFlight;
            }
            return Err(AttemptCancelError::Terminal);
        }
        if !matches!(
            x.phase,
            AttemptCancelPhase::PreAdmission | AttemptCancelPhase::PayloadPreparationInFlight
        ) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::CommitAuthorized;
        Ok(())
    }

    /// Fixture-only transition after the worker reports Started. Keep the
    /// transferred capability uncertain until the supervisor owns the session.
    #[cfg(feature = "supervisor-test-fixtures")]
    pub(crate) fn begin_fixture_probe_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.pending_executable.is_some() || x.operation.is_some() || x.arbiter_reservation_active
            || !x.remote_executable_unconfirmed || !x.direct_executable_unconfirmed
            || !matches!(x.phase, AttemptCancelPhase::PreAdmission | AttemptCancelPhase::PayloadPreparationInFlight)
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = AttemptCancelPhase::CommitAuthorized;
        Ok(())
    }

    /// Called only after successful supervisor registration; it transfers
    /// lifecycle responsibility, and is not a proof of global FD disposal.
    #[cfg(feature = "supervisor-test-fixtures")]
    pub(crate) fn complete_fixture_probe_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() || x.pending_executable.is_some()
            || !x.remote_executable_unconfirmed || !x.direct_executable_unconfirmed
            || x.phase != AttemptCancelPhase::CommitAuthorized
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.remote_executable_unconfirmed = false;
        x.direct_executable_unconfirmed = false;
        x.phase = AttemptCancelPhase::Committed;
        Ok(())
    }

    pub fn complete_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() || x.remote_executable_unconfirmed || x.phase != AttemptCancelPhase::CommitAuthorized {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.phase = AttemptCancelPhase::Committed;
        Ok(())
    }

    pub fn fail_commit(&self, outcome: RecoveryOutcome) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() || x.phase != AttemptCancelPhase::CommitAuthorized {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = match if x.remote_executable_unconfirmed { RecoveryOutcome::Indeterminate } else { outcome } {
            RecoveryOutcome::Indeterminate => AttemptCancelPhase::RecoveryIndeterminate,
            RecoveryOutcome::Completed | RecoveryOutcome::Failed => {
                AttemptCancelPhase::RecoveryFailed
            }
        };
        Ok(())
    }

    pub fn fail_without_cancel(&self, outcome: RecoveryOutcome) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if terminal(x.phase) {
            return Ok(());
        }
        let outcome = if x.remote_executable_unconfirmed || x.arbiter_reservation_active {
            RecoveryOutcome::Indeterminate
        } else {
            outcome
        };
        discard_pending_executable(&mut x);
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = if is_cancel_active(x.phase) {
            outcome_to_phase(outcome)
        } else {
            match outcome {
                RecoveryOutcome::Indeterminate => AttemptCancelPhase::RecoveryIndeterminate,
                RecoveryOutcome::Completed | RecoveryOutcome::Failed => {
                    AttemptCancelPhase::RecoveryFailed
                }
            }
        };
        Ok(())
    }

    pub fn request_cancel(&self) -> CancellationRequest {
        let (result, hooks) = {
            let Ok(mut x) = self.inner.lock() else {
                return CancellationRequest::RejectedTerminal;
            };
            match x.phase {
                AttemptCancelPhase::CommitAuthorized | AttemptCancelPhase::Committed => {
                    (CancellationRequest::RejectedCommitted, None)
                }
                p if terminal(p) => (CancellationRequest::RejectedTerminal, None),
                AttemptCancelPhase::CancelRequested
                | AttemptCancelPhase::CancelAccepted
                | AttemptCancelPhase::RecoveryInFlight => {
                    (CancellationRequest::AlreadyRequested, None)
                }
                _ => {
                    discard_pending_executable(&mut x);
                    x.phase = AttemptCancelPhase::CancelAccepted;
                    (
                        CancellationRequest::Accepted,
                        Some((x.worker_abort.take(), x.pam_abort.take())),
                    )
                }
            }
        };
        if let Some((worker_abort, pam_abort)) = hooks {
            if let Some(abort) = worker_abort {
                abort();
            }
            if let Some(abort) = pam_abort {
                abort();
            }
        }
        result
    }

    pub fn confirm_recovery(&self, outcome: RecoveryOutcome) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if !matches!(
            x.phase,
            AttemptCancelPhase::CancelAccepted | AttemptCancelPhase::RecoveryInFlight
        ) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if (x.remote_executable_unconfirmed || x.arbiter_reservation_active) && outcome == RecoveryOutcome::Completed {
            return Err(AttemptCancelError::InvalidTransition);
        }
        discard_pending_executable(&mut x);
        x.worker_abort = None;
        x.pam_abort = None;
        x.phase = outcome_to_phase(if x.remote_executable_unconfirmed || x.arbiter_reservation_active {
            RecoveryOutcome::Indeterminate
        } else {
            outcome
        });
        Ok(())
    }
}
