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

impl NoExecutableCapturedProof {
    pub fn identity(&self) -> AttemptCancelIdentity {
        self.identity
    }
}

impl AttemptCancelState {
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
            x.executable_capture_disallowed = true;
            return Ok(LocalExecutableDisposalProof {
                identity: self.identity,
                executable_digest,
            });
        }
        if let Some(executable_digest) = x.unsent_executable_disposed_digest.take() {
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
        x.executable_capture_disallowed = true;
        Ok(NoExecutableCapturedProof {
            identity: self.identity,
        })
    }
}
