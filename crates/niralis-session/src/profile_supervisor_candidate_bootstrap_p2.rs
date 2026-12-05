impl UnboundCandidate {
    pub fn pid(&self) -> io::Result<u32> { Ok(self.child.as_ref().ok_or_else(denied)?.id()) }
    pub fn bind(mut self, binding: AttemptBinding) -> io::Result<Candidate> {
        if !binding.valid() { return Err(denied()); }
        let process = self.child.as_mut().ok_or_else(denied)?;
        let parent = self.socket.as_ref().ok_or_else(denied)?;
        let uid = self.uid; let gid = self.gid; let strict = self.strict;
        let result = (|| {
            let mut challenge = [0u8; 32];
            if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
            send(parent, &Frame { version: VERSION, kind: "hello".into(), binding: binding.clone(), challenge })?;
            let frame = receive(parent, process.id(), uid, gid)?;
            check(&frame, "ready", &binding, &challenge)?;
            if strict {
                let status = std::fs::read_to_string(format!("/proc/{}/status", process.id()))?;
                if status.len() > 65536 || !strict_status_ok(&status, uid, gid) { return Err(denied()); }
                require_supervisor_domain(process.id())?;
            }
            if process.try_wait()?.is_some() { return Err(denied()); }
            Ok(())
        })();
        result?;
        Ok(Candidate {
            child: self.child.take().ok_or_else(denied)?,
            socket: self.socket.take().ok_or_else(denied)?,
            binding,
            uid,
            gid,
            authority_requested: false,
            capture_intent_requested: false,
            rollback_requested: false,
            handoff_requested: false,
            pending_challenge: None,
        })
    }
}

impl Candidate {
    pub fn request_launch_handoff(
        &mut self,
        ticket: niralis_discovery::ProfileCaptureTicket,
    ) -> io::Result<AuthenticatedProfileLaunchHandoff> {
        if !self.authority_requested
            || !self.capture_intent_requested
            || self.pending_challenge.is_some()
            || self.rollback_requested
            || std::mem::replace(&mut self.handoff_requested, true)
        {
            return Err(denied());
        }
        let challenge = self.exchange("request-launch-handoff", "launch-handoff-request")?;
        self.complete_exchange(
            "launch-handoff-issued",
            "launch-handoff-received",
            challenge,
        )?;
        Ok(AuthenticatedProfileLaunchHandoff {
            binding: self.binding.clone(),
            ticket,
        })
    }
}
