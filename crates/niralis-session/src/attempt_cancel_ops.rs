impl AttemptCancelState {
    /// Install the captured FD under the same lock that linearizes cancellation.
    /// Caller must have validated fs-verity and transaction binding; this is not
    /// a production authorization to execute. A cancelled capture is closed here
    /// before its recovery can be marked completed.
    pub fn complete_executable_capture(
        &self,
        operation: u64,
        fd: std::os::fd::OwnedFd,
        verity_digest: [u8; 32],
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        if x.phase == AttemptCancelPhase::CancelAccepted {
            drop(fd);
            x.operation = None;
            x.phase = AttemptCancelPhase::RecoveryCompleted;
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::ReserveInFlight || x.pending_executable.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.pending_executable = Some(PendingExecutable {
            fd,
            verity_digest,
            sent: false,
        });
        x.operation = None;
        x.phase = AttemptCancelPhase::PreAdmission;
        Ok(())
    }

    /// Begin the admission reservation while retaining an installed executable.
    /// This is separate from normal reservations so no traditional path silently
    /// carries a descriptor. Commit remains prohibited while it is pending.
    pub fn begin_reservation_with_executable(
        &self,
        operation: u64,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) || is_cancel_active(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::PreAdmission
            || x.operation.is_some()
            || x.pending_executable.is_none()
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = Some(operation);
        x.phase = AttemptCancelPhase::ReserveInFlight;
        Ok(())
    }

    /// Queue one descriptor on a dedicated private socket only after a worker
    /// abort hook is registered. The caller owns the receiver lifecycle and
    /// must reap/close it. RecoveryCompleted is rejected after send until a
    /// future integration provides a verified disposal transition. This method
    /// is not wired into the launcher and cannot authorize commit or execution.
    pub fn send_executable_to_worker(
        &self,
        identity: AttemptCancelIdentity,
        socket: &std::os::unix::net::UnixDatagram,
        binding: &[u8; 32],
    ) -> Result<[u8; 32], AttemptCancelError> {
        if identity != self.identity {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) || is_cancel_active(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::PayloadPreparationInFlight
            || x.operation.is_some()
            || x.worker_abort.is_none()
            || !x.effect_active
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        let pending = x
            .pending_executable
            .as_mut()
            .ok_or(AttemptCancelError::InvalidTransition)?;
        if pending.sent {
            return Err(AttemptCancelError::InvalidTransition);
        }
        crate::capability_transport::send(socket, &pending.fd, binding)
            .map_err(|_| AttemptCancelError::InvalidTransition)?;
        pending.sent = true;
        let digest = pending.verity_digest;
        x.remote_executable_unconfirmed = true;
        Ok(digest)
    }

    /// Direct-stream send: mark remote ownership uncertain before sendmsg,
    /// since a short stream write may already have transferred SCM_RIGHTS.
    /// Unlike the historical worker channel, worker reap cannot clear this.
    pub(crate) fn send_executable_to_probe(
        &self,
        identity: AttemptCancelIdentity,
        socket: &std::os::unix::net::UnixStream,
        binding: &[u8; 32],
    ) -> Result<[u8; 32], AttemptCancelError> {
        if identity != self.identity { return Err(AttemptCancelError::IdentityMismatch); }
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) || is_cancel_active(x.phase) { return Err(AttemptCancelError::Terminal); }
        if x.phase != AttemptCancelPhase::PayloadPreparationInFlight
            || x.operation.is_some() || x.worker_abort.is_none() || !x.effect_active {
            return Err(AttemptCancelError::InvalidTransition);
        }
        let pending = x.pending_executable.as_mut().ok_or(AttemptCancelError::InvalidTransition)?;
        if pending.sent { return Err(AttemptCancelError::InvalidTransition); }
        pending.sent = true;
        let digest = pending.verity_digest;
        // No retry and no successful cleanup without a proof covering the
        // probe, descendants, local references and the socket queue.
        x.remote_executable_unconfirmed = true;
        x.direct_executable_unconfirmed = true;
        let pending = x.pending_executable.as_ref().ok_or(AttemptCancelError::InvalidTransition)?;
        crate::capability_transport::send(socket, &pending.fd, binding)
            .map_err(|_| AttemptCancelError::InvalidTransition)?;
        Ok(digest)
    }

    pub(crate) fn remote_executable_unconfirmed(&self) -> bool {
        self.inner
            .lock()
            .map(|x| x.remote_executable_unconfirmed)
            .unwrap_or(true)
    }

    pub(crate) fn accept_capability_reap(
        &self,
        proof: crate::worker_attempt::CapabilityReapProof,
    ) -> Result<(), AttemptCancelError> {
        if !proof.matches(self.identity) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if !x.remote_executable_unconfirmed || x.direct_executable_unconfirmed {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.remote_executable_unconfirmed = false;
        Ok(())
    }

    pub fn ensure_pre_admission(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.phase == AttemptCancelPhase::CancelAccepted
            && !x.effect_active
            && !x.remote_executable_unconfirmed
            && x.operation.is_none()
        {
            x.worker_abort = None;
            x.pam_abort = None;
            x.phase = AttemptCancelPhase::RecoveryCompleted;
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
        if (x.pending_executable.is_some() && x.phase == AttemptCancelPhase::PreAdmission)
            || x.operation.is_some()
            || !matches!(
                x.phase,
                AttemptCancelPhase::PreAdmission | AttemptCancelPhase::PayloadPreparationInFlight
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
            if effect_created || x.effect_active || x.remote_executable_unconfirmed {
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
