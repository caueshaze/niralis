impl AttemptCancelState {
    /// Install the captured FD under the same lock that linearizes cancellation.
    /// Caller must have validated fs-verity and transaction binding; this is not
    /// a production authorization to execute. A cancelled capture is closed here
    /// before its recovery can be marked completed.
    pub fn complete_prepared_executable_capture(
        &self,
        operation: u64,
        captured: niralis_discovery::verified_executable::PreparedVerifiedExecutable,
    ) -> Result<(), AttemptCancelError> {
        let (executable, selection) = captured.into_parts();
        let verity_digest = *executable.verity_digest();
        self.install_executable_capture(operation, executable.into_file().into(), verity_digest, Some(selection))
    }

    /// True only for a live, unsent capture paired with this exact active selection.
    pub fn has_prepared_executable(&self, prepared: &niralis_discovery::PreparedSessionLaunch) -> bool {
        let Ok(_permit) = prepared.lock_active_authority() else { return false; };
        let Ok(inner) = self.inner.lock() else { return false; };
        !terminal(inner.phase) && !is_cancel_active(inner.phase) && inner.operation.is_none()
            && inner.pending_executable.as_ref().is_some_and(|pending|
                !pending.sent && pending.selection.as_ref() == Some(prepared))
    }

    /// Tests may use measured but non-RootOwned fixture descriptors.
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    pub fn complete_verified_executable_capture(
        &self,
        operation: u64,
        executable: niralis_discovery::verified_executable::VerifiedExecutable,
    ) -> Result<(), AttemptCancelError> {
        let verity_digest = *executable.verity_digest();
        self.install_executable_capture(operation, executable.into_file().into(), verity_digest, None)
    }

    /// Test fixture only: inject arbitrary descriptors to exercise rejection and cleanup.
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    pub fn complete_executable_capture(
        &self,
        operation: u64,
        fd: std::os::fd::OwnedFd,
        verity_digest: [u8; 32],
    ) -> Result<(), AttemptCancelError> {
        self.install_executable_capture(operation, fd, verity_digest, None)
    }

    fn install_executable_capture(
        &self,
        operation: u64,
        fd: std::os::fd::OwnedFd,
        verity_digest: [u8; 32],
        selection: Option<niralis_discovery::PreparedSessionLaunch>,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        if x.phase == AttemptCancelPhase::CancelAccepted {
            use std::os::fd::AsRawFd;
            let fd_open = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0;
            drop(fd);
            if fd_open && !x.remote_executable_unconfirmed && !x.direct_executable_unconfirmed {
                x.unsent_executable_disposed_digest = Some(verity_digest);
            }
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
            || x.executable_capture_disallowed
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.pending_executable = Some(PendingExecutable {
            fd,
            verity_digest,
            selection,
            sent: false,
        });
        x.unsent_executable_disposed_digest = None;
        x.operation = None;
        x.phase = if x.effect_active {
            AttemptCancelPhase::AdmittingReserved
        } else {
            AttemptCancelPhase::PreAdmission
        };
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
            || (x.pending_executable.is_none() && x.pending_owner_selection.is_none())
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = Some(operation);
        x.phase = AttemptCancelPhase::ReserveInFlight;
        Ok(())
    }

    /// Direct-stream send: mark remote ownership uncertain before sendmsg,
    /// since a short stream write may already have transferred SCM_RIGHTS.
    /// Worker reap alone can never clear remote ownership.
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
        x.direct_disposal_binding = Some(DirectCapabilityBinding {
            binding: *binding,
            verity_digest: digest,
            probe_pid: 0,
        });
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

    pub(crate) fn bind_direct_probe_identity(
        &self, identity: AttemptCancelIdentity, binding: &[u8; 32],
        verity_digest: &[u8; 32], probe_pid: u32,
    ) -> Result<(), AttemptCancelError> {
        if identity != self.identity || probe_pid == 0 { return Err(AttemptCancelError::IdentityMismatch); }
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        let transfer = x.direct_disposal_binding.ok_or(AttemptCancelError::InvalidTransition)?;
        if !x.direct_executable_unconfirmed || transfer.binding != *binding
            || transfer.verity_digest != *verity_digest
            || (transfer.probe_pid != 0 && transfer.probe_pid != probe_pid)
        { return Err(AttemptCancelError::IdentityMismatch); }
        x.direct_disposal_binding.as_mut().ok_or(AttemptCancelError::InvalidTransition)?.probe_pid = probe_pid;
        Ok(())
    }

    pub fn pending_executable_verity_digest(&self) -> Option<[u8; 32]> {
        self.inner
            .lock()
            .ok()
            .and_then(|x| x.pending_executable.as_ref().map(|p| p.verity_digest))
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub(crate) fn dispose_local_after_probe_send(
        &self,
        expected: AttemptCancelIdentity,
    ) -> Result<(), AttemptCancelError> {
        if expected != self.identity {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        let Some(pending) = x.pending_executable.as_ref() else {
            return Err(AttemptCancelError::InvalidTransition);
        };
        if !pending.sent {
            return Err(AttemptCancelError::InvalidTransition);
        }
        // Drop and close the local FD while keeping remote_executable_unconfirmed
        // true until CommitExec/Started or proven remote+queued disposal.
        drop(x.pending_executable.take());
        Ok(())
    }

}
include!("attempt_cancel_ops_tail.rs");
