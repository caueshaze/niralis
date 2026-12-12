fn hello_exchange(
    child: &mut Child,
    socket: &UnixDatagram,
    uid: u32,
    gid: u32,
    strict: bool,
    binding: &AttemptBinding,
) -> io::Result<()> {
    let mut challenge = [0u8; 32];
    if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
    send(socket, &Frame { version: VERSION, kind: "hello".into(), binding: binding.clone(), challenge })?;
    let frame = receive(socket, child.id(), uid, gid)?;
    check(&frame, "ready", binding, &challenge)?;
    if strict {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
        if status.len() > 65536 || !strict_status_ok(&status, uid, gid) { return Err(denied()); }
        require_supervisor_domain(child.id())?;
    }
    if child.try_wait()?.is_some() { return Err(denied()); }
    Ok(())
}

fn fresh_candidate(transport: CandidateTransport, binding: AttemptBinding) -> Candidate {
    Candidate {
        transport,
        binding,
        authority_requested: false,
        capture_intent_requested: false,
        rollback_requested: false,
        handoff_requested: false,
        handoff_completed: false,
        rollback_completed: false,
        rollback_released: false,
        dead: false,
        pending_challenge: None,
    }
}

impl UnboundCandidate {
    pub fn pid(&self) -> io::Result<u32> { Ok(self.child.as_ref().ok_or_else(denied)?.id()) }
    pub fn bind(mut self, binding: AttemptBinding) -> io::Result<Candidate> {
        if !binding.valid() {
            let pid = self.pid().ok();
            log_teardown_failure(pid, self.disconnect_and_wait());
            return Err(denied());
        }
        let strict = self.strict;
        let exchange = {
            let (child, socket) = (self.child.as_mut(), self.socket.as_ref());
            match (child, socket) {
                (Some(child), Some(socket)) => {
                    hello_exchange(child, socket, self.uid, self.gid, strict, &binding)
                }
                _ => Err(denied()),
            }
        };
        if let Err(error) = exchange {
            let pid = self.pid().ok();
            log_teardown_failure(pid, self.disconnect_and_wait());
            return Err(error);
        }
        Ok(fresh_candidate(
            CandidateTransport {
                child: self.child.take().ok_or_else(denied)?,
                socket: self.socket.take().ok_or_else(denied)?,
                uid: self.uid,
                gid: self.gid,
                strict,
            },
            binding,
        ))
    }
}

impl CandidateTransport {
    pub fn pid(&self) -> u32 { self.child.id() }
    pub fn require_alive(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() { return Err(denied()); }
        Ok(())
    }
    /// Liveness peek that neither marks the context dead nor consumes it.
    pub fn peek_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    /// A reusable transport must hold no unread datagram: anything pending
    /// here would be consumed as the next attempt's first frame.
    pub fn no_pending_messages(&self) -> io::Result<()> {
        let mut pfd = libc::pollfd { fd: self.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, 0) };
        if n != 0 { return Err(denied()); }
        Ok(())
    }
    pub fn bind_attempt(mut self, binding: AttemptBinding) -> io::Result<Candidate> {
        if !binding.valid() {
            let pid = self.pid();
            log_teardown_failure(Some(pid), self.disconnect_and_wait());
            return Err(denied());
        }
        if let Err(error) = self.no_pending_messages() {
            let pid = self.pid();
            log_teardown_failure(Some(pid), self.disconnect_and_wait());
            return Err(error);
        }
        if let Err(error) =
            hello_exchange(&mut self.child, &self.socket, self.uid, self.gid, self.strict, &binding)
        {
            let pid = self.pid();
            log_teardown_failure(Some(pid), self.disconnect_and_wait());
            return Err(error);
        }
        Ok(fresh_candidate(self, binding))
    }
}

impl Candidate {
    /// Recover the persistent transport after a clean terminal exchange.
    /// Consumed authority objects stay consumed; only the transport (child,
    /// socket, pinned credentials) crosses into the next attempt.
    pub fn into_transport(self) -> io::Result<CandidateTransport> {
        let Candidate {
            transport,
            dead,
            handoff_completed,
            rollback_released,
            ..
        } = self;
        let mut transport = transport;
        if dead || (!handoff_completed && !rollback_released) {
            let pid = transport.pid();
            log_teardown_failure(Some(pid), transport.disconnect_and_wait());
            return Err(denied());
        }
        if !transport.peek_alive() {
            let pid = transport.pid();
            log_teardown_failure(Some(pid), transport.disconnect_and_wait());
            return Err(denied());
        }
        if let Err(error) = transport.no_pending_messages() {
            let pid = transport.pid();
            log_teardown_failure(Some(pid), transport.disconnect_and_wait());
            return Err(error);
        }
        Ok(transport)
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
        self.handoff_completed = true;
        Ok(AuthenticatedProfileLaunchHandoff {
            binding: self.binding.clone(),
            ticket,
        })
    }
}

impl Candidate {
    fn exchange(&mut self, kind: &str, reply_kind: &str) -> io::Result<[u8; 32]> {
        let result = self.exchange_inner(kind, reply_kind);
        if result.is_err() { self.dead = true; }
        result
    }
    fn exchange_inner(&mut self, kind: &str, reply_kind: &str) -> io::Result<[u8; 32]> {
        self.require_alive()?;
        let mut challenge = [0u8; 32];
        if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize {
            return Err(denied());
        }
        send(&self.transport.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.transport.socket, self.transport.child.id(), self.transport.uid, self.transport.gid)?;
        check(&reply, reply_kind, &self.binding, &challenge)?;
        self.require_alive()?;
        Ok(challenge)
    }
    fn complete_exchange(&mut self, kind: &str, reply_kind: &str, challenge: [u8; 32]) -> io::Result<()> {
        let result = self.complete_exchange_inner(kind, reply_kind, challenge);
        if result.is_err() { self.dead = true; }
        result
    }
    fn complete_exchange_inner(&mut self, kind: &str, reply_kind: &str, challenge: [u8; 32]) -> io::Result<()> {
        self.require_alive()?;
        send(&self.transport.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.transport.socket, self.transport.child.id(), self.transport.uid, self.transport.gid)?;
        check(&reply, reply_kind, &self.binding, &challenge)?;
        self.require_alive()
    }
    pub fn require_alive(&mut self) -> io::Result<()> {
        let result = self.transport.require_alive();
        if result.is_err() { self.dead = true; }
        result
    }
    pub fn disconnect(self) {
        let pid = self.pid();
        log_teardown_failure(Some(pid), self.disconnect_and_wait());
    }
    pub fn disconnect_and_wait(self) -> io::Result<()> {
        self.transport.disconnect_and_wait()
    }
    pub fn disconnect_and_wait_with_timeout(self, timeout: Duration) -> io::Result<()> {
        self.transport.disconnect_and_wait_with_timeout(timeout)
    }
}
