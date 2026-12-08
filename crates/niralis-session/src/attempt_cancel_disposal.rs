/// Non-clonable witness proving a previously captured executable descriptor
/// was closed in-process before any send or IPC transfer occurred.
#[derive(Debug)]
pub struct LocalExecutableDisposalProof {
    identity: AttemptCancelIdentity,
    executable_digest: [u8; 32],
}

fn discard_pending_executable(x: &mut Inner) {
    if let Some(pending) = x.pending_executable.take() {
        if !pending.sent && !x.remote_executable_unconfirmed && !x.direct_executable_unconfirmed {
            x.unsent_executable_disposed_digest = Some(pending.verity_digest);
        } else {
            x.unsent_executable_disposed_digest = None;
        }
    }
}

impl LocalExecutableDisposalProof {
    pub fn identity(&self) -> AttemptCancelIdentity {
        self.identity
    }

    pub fn executable_digest(&self) -> [u8; 32] {
        self.executable_digest
    }
}

/// Non-clonable witness proving this attempt closed before any executable
/// descriptor was installed or transferred.
#[derive(Debug)]
pub struct NoExecutableCapturedProof {
    identity: AttemptCancelIdentity,
}

/// Compositional cleanup facts for a direct launcher-to-probe transfer. This
/// deliberately distinguishes local handles, both exclusive socket ends, the
/// SCM_RIGHTS queue, and every process that could carry the capability.
/// It is an input to the proof evaluator, never a receipt from the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct DirectCapabilityDisposalFacts {
    pub(crate) attempt: AttemptCancelIdentity,
    pub(crate) scope: crate::profile_supervisor_candidate::AttemptBinding,
    pub(crate) binding: [u8; 32],
    pub(crate) verity_digest: [u8; 32],
    pub(crate) probe_pid: u32,
    pub(crate) local_reference_closed: bool,
    pub(crate) launcher_endpoint_exclusive_and_closed: bool,
    pub(crate) probe_endpoint_exclusive_and_closed: bool,
    pub(crate) queued_references_discarded: bool,
    pub(crate) exact_probe_and_carriers_terminated: bool,
    pub(crate) no_export_invariant_held: bool,
}

/// Non-clonable witness for complete direct-transfer disposal. A successful
/// probe exec is not rollback disposal and cannot produce this witness.
#[derive(Debug)]
// The owner producer requires a pinned effective policy window and confirmed
// carrier termination. The operational launch gate remains separate and closed.
#[allow(dead_code)]
pub(crate) struct DirectCapabilityDisposalProof {
    attempt: AttemptCancelIdentity,
    scope: crate::profile_supervisor_candidate::AttemptBinding,
    binding: [u8; 32],
    verity_digest: [u8; 32],
    probe_pid: u32,
}

impl DirectCapabilityDisposalProof {
    pub(crate) fn attempt(&self) -> AttemptCancelIdentity { self.attempt }
    pub(crate) fn scope(&self) -> &crate::profile_supervisor_candidate::AttemptBinding { &self.scope }
    pub(crate) fn binding(&self) -> [u8; 32] { self.binding }
    pub(crate) fn verity_digest(&self) -> [u8; 32] { self.verity_digest }
    pub(crate) fn probe_pid(&self) -> u32 { self.probe_pid }
}

#[allow(dead_code)]
impl DirectCapabilityDisposalFacts {
    pub(crate) fn prove(self) -> Result<DirectCapabilityDisposalProof, AttemptCancelError> {
        if self.attempt.request_id == 0 || self.attempt.attempt_id == 0 || self.probe_pid == 0
            || self.scope.attempt != self.attempt.attempt_id
            || self.scope.seat.is_empty() || self.scope.lifecycle.is_empty() || self.scope.generation == 0
            || !self.local_reference_closed
            || !self.launcher_endpoint_exclusive_and_closed
            || !self.probe_endpoint_exclusive_and_closed
            || !self.queued_references_discarded
            || !self.exact_probe_and_carriers_terminated
            || !self.no_export_invariant_held
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        Ok(DirectCapabilityDisposalProof {
            attempt: self.attempt, scope: self.scope, binding: self.binding,
            verity_digest: self.verity_digest, probe_pid: self.probe_pid,
        })
    }
}

impl NoExecutableCapturedProof {
    pub fn identity(&self) -> AttemptCancelIdentity {
        self.identity
    }
}

impl AttemptCancelState {
    #[cfg(test)]
    pub(crate) fn fixture_mark_direct_transfer_uncertain(
        &self,
        binding: [u8; 32],
        verity_digest: [u8; 32],
        probe_pid: u32,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.remote_executable_unconfirmed = true;
        inner.direct_executable_unconfirmed = true;
        inner.direct_disposal_binding = Some(DirectCapabilityBinding { binding, verity_digest, probe_pid });
    }

    /// Consume a complete disposal witness for this exact attempt and the
    /// transfer that was marked uncertain before sendmsg. This is the only
    /// rollback transition that clears the direct-transfer uncertainty.
    #[allow(dead_code)]
    pub(crate) fn complete_direct_disposal(
        &self,
        proof: DirectCapabilityDisposalProof,
    ) -> Result<(), AttemptCancelError> {
        if proof.attempt() != self.identity { return Err(AttemptCancelError::IdentityMismatch); }
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        let transfer = x.direct_disposal_binding.ok_or(AttemptCancelError::InvalidTransition)?;
        if !x.direct_executable_unconfirmed || !x.remote_executable_unconfirmed
            || x.pending_executable.is_some()
            || !matches!(x.phase, AttemptCancelPhase::CancelRequested | AttemptCancelPhase::CancelAccepted | AttemptCancelPhase::RecoveryInFlight)
            || transfer.binding != proof.binding()
            || transfer.verity_digest != proof.verity_digest()
            || (transfer.probe_pid != 0 && transfer.probe_pid != proof.probe_pid())
        { return Err(AttemptCancelError::IdentityMismatch); }
        x.direct_executable_unconfirmed = false;
        x.remote_executable_unconfirmed = false;
        x.direct_disposal_binding = None;
        x.pending_executable.take();
        Ok(())
    }

    pub fn dispose_unsent_executable_for_rollback(
        &self,
        expected: AttemptCancelIdentity,
    ) -> Result<LocalExecutableDisposalProof, AttemptCancelError> {
        use std::os::fd::AsRawFd;
        if expected != self.identity {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some()
            || x.remote_executable_unconfirmed
            || x.direct_executable_unconfirmed
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if let Some(pending) = x.pending_executable.take() {
            let fd_open = unsafe { libc::fcntl(pending.fd.as_raw_fd(), libc::F_GETFD) } >= 0;
            if pending.sent || !fd_open {
                drop(pending);
                return Err(AttemptCancelError::InvalidTransition);
            }
            let executable_digest = pending.verity_digest;
            drop(pending);
            x.unsent_executable_disposed_digest = None;
            x.pending_owner_selection.take();
        x.executable_capture_disallowed = true;
            return Ok(LocalExecutableDisposalProof {
                identity: self.identity,
                executable_digest,
            });
        }
        if let Some(executable_digest) = x.unsent_executable_disposed_digest.take() {
            x.pending_owner_selection.take();
        x.executable_capture_disallowed = true;
            return Ok(LocalExecutableDisposalProof {
                identity: self.identity,
                executable_digest,
            });
        }
        Err(AttemptCancelError::InvalidTransition)
    }

    pub fn prove_no_captured_executable_for_rollback(
        &self,
        expected: AttemptCancelIdentity,
    ) -> Result<NoExecutableCapturedProof, AttemptCancelError> {
        if expected != self.identity {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some()
            || x.pending_executable.is_some()
            || x.unsent_executable_disposed_digest.is_some()
            || x.remote_executable_unconfirmed
            || x.direct_executable_unconfirmed
        {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.pending_owner_selection.take();
        x.executable_capture_disallowed = true;
        Ok(NoExecutableCapturedProof {
            identity: self.identity,
        })
    }
}
