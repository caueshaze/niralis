impl PendingExecHandoff for ProfileProbePending {
    fn report(&self) -> &SessionChildReport {
        &self.report
    }
    fn authoritative_pidfd(&self) -> RawFd {
        self.pidfd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
    fn prepare_capability(&mut self) -> Result<(), SessionChildError> {
        if self.prepare_sent {
            return Err(SessionChildError::IoFailed);
        }
        self.prepare_sent = true;
        let stdin = self.stdin.as_mut().ok_or(SessionChildError::IoFailed)?;
        let msg = crate::session_child::SessionChildEnvelope {
            version: crate::session_child::SESSION_CHILD_PROTOCOL_VERSION,
            message: crate::session_child::SessionChildCommit::PrepareCapability,
        };
        serde_json::to_writer(&mut *stdin, &msg).map_err(|_| SessionChildError::IoFailed)?;
        stdin.write_all(b"\n").map_err(|_| SessionChildError::IoFailed)?;
        stdin.flush().map_err(|_| SessionChildError::IoFailed)
    }
    fn commit_exec(mut self: Box<Self>) -> Result<SessionChildReport, SessionChildError> {
        let mut stdin = self.stdin.take().ok_or(SessionChildError::IoFailed)?;
        let msg = crate::session_child::SessionChildEnvelope {
            version: crate::session_child::SESSION_CHILD_PROTOCOL_VERSION,
            message: crate::session_child::SessionChildCommit::Exec,
        };
        serde_json::to_writer(&mut stdin, &msg).map_err(|_| SessionChildError::IoFailed)?;
        stdin.write_all(b"\n").map_err(|_| SessionChildError::IoFailed)?;
        stdin.flush().map_err(|_| SessionChildError::IoFailed)?;
        drop(stdin);
        let status_fd = self.status_read.take().ok_or(SessionChildError::IoFailed)?;
        let mut file = std::fs::File::from(status_fd);
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut file, &mut buf).map_err(|_| SessionChildError::IoFailed)?;
        if n != 0 {
            return Err(SessionChildError::ExitFailed);
        }
        if self.child.try_wait().map_err(|_| SessionChildError::IoFailed)?.is_some() {
            return Err(SessionChildError::ExitFailed);
        }
        *self.state.pidfd.lock().map_err(|_| SessionChildError::IoFailed)? = self.pidfd.take();
        self.completed = true;
        emit_fixture_event("CommitExecCalled:count=1");
        Ok(self.report.clone())
    }
    fn abort(mut self: Box<Self>) -> Result<(), SessionChildError> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.completed = true;
        Ok(())
    }
}

impl Drop for ProfileProbePending {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
