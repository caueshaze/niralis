impl Drop for OwnedCapture {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        // Best-effort termination is never proof. Only rollback's confirmed
        // wait and pidfd exit under the policy window can produce a witness.
        let _ = self.child.kill();
        let deadline = Instant::now() + Duration::from_millis(50);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl OwnedCapture {
    /// Called only after the sole arbiter durably marks this exact transfer.
    /// The callback cannot receive or export a descriptor: it sees only binding.
    pub(crate) fn transfer(
        &mut self,
        state:&crate::AttemptCancelState,
        pid:u32,
        uid:u32,
        persist:impl FnOnce(crate::launcher::CapabilityDisposalBinding) -> io::Result<()>,
    ) -> io::Result<()> {
        let selection = self.selection.clone();
        let _permit = selection.as_ref().map(|s|s.lock_active_authority()).transpose().map_err(|_|rejected())?;
        if selection.is_none() {
            #[cfg(not(any(test,feature="supervisor-test-fixtures")))]
            return Err(rejected());
            #[cfg(any(test,feature="supervisor-test-fixtures"))]
            if self.fixture_binary.is_none() {return Err(rejected());}
        }
        if self.probe.is_some() || pid == 0 || pid > i32::MAX as u32 {return Err(rejected());}
        let raw = unsafe {libc::syscall(libc::SYS_pidfd_open,pid as libc::pid_t,0)};
        if raw < 0 {return Err(io::Error::last_os_error());}
        let pidfd = unsafe {OwnedFd::from_raw_fd(raw as i32)};
        require_live(&pidfd)?;
        require_probe_label(self, pid, "niralis_i1c_probe_t")?;
        require_live(&pidfd)?;
        self.policy.check()?;
        // No byte authorizing send has left the parent yet.
        let bound = state.begin_owner_transfer(self,pid)
            .map_err(|_| rejected())?;
        self.probe = Some((pid,pidfd));
        self.attempt = Some(state.identity());
        persist(bound)?;
        #[derive(Serialize)]
        struct Peer {version:u32,binding:[u8;32],probe_pid:u32,probe_uid:u32}
        self.send(&Peer {version:1,binding:self.ready.binding,probe_pid:pid,probe_uid:uid})?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Confirmation {version:u32,binding:[u8;32],verity_measure:[u8;32],probe_pid:u32}
        let confirmation:Confirmation = self.receive()?;
        if confirmation.version != 7 || confirmation.binding != self.ready.binding
            || confirmation.verity_measure != self.ready.verity_measure || confirmation.probe_pid != pid {
            return Err(rejected());
        }
        self.policy.check()
    }

    pub(crate) fn rollback(mut self, state:&crate::AttemptCancelState,
        scope:crate::profile_supervisor_candidate::AttemptBinding,
    ) -> io::Result<crate::attempt_cancel::DirectCapabilityDisposalProof> {
        if self.attempt != Some(state.identity()) {return Err(rejected());}
        if !matches!(state.request_cancel(), crate::CancellationRequest::Accepted | crate::CancellationRequest::AlreadyRequested) {
            return Err(rejected());
        }
        let (pid,pidfd) = self.probe.as_ref().ok_or_else(rejected)?;
        // Cancellation's existing lock excludes authorize_commit. A committed
        // execution can never reach this constructor, even after it exits.
        self.policy.check()?;
        let signal = unsafe {libc::syscall(libc::SYS_pidfd_send_signal,pidfd.as_raw_fd(),libc::SIGKILL,std::ptr::null::<libc::siginfo_t>(),0)};
        if signal != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {return Err(rejected());}
        let _ = self.child.kill();
        let deadline = Instant::now()+Duration::from_secs(5);
        loop {
            self.policy.check()?;
            let mut poll = libc::pollfd {fd:pidfd.as_raw_fd(),events:libc::POLLIN,revents:0};
            let result = unsafe {libc::poll(&mut poll,1,10)};
            if result < 0 {return Err(rejected());}
            if result > 0 && poll.revents & libc::POLLIN != 0 && self.child.try_wait()?.is_some() {break;}
            if Instant::now() >= deadline {return Err(rejected());}
        }
        self.policy.check()?;
        // The owner created/captured only after sanitation; no fork, other
        // FD consumer or outside ptracer is allowed by the exact pinned policy.
        // Both carrier exits close local handles, both endpoints and the queue.
        crate::attempt_cancel::DirectCapabilityDisposalFacts {
            attempt:state.identity(),scope,binding:self.ready.binding,
            verity_digest:self.ready.verity_measure,probe_pid:*pid,
            local_reference_closed:true,launcher_endpoint_exclusive_and_closed:true,
            probe_endpoint_exclusive_and_closed:true,queued_references_discarded:true,
            exact_probe_and_carriers_terminated:true,no_export_invariant_held:true,
        }.prove().map_err(|_| rejected())
    }
}

fn require_probe_label(_owner: &OwnedCapture, pid: u32, expected: &str) -> io::Result<()> {
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    if let Some(binary) = _owner
        .fixture_probe_binary
        .as_ref()
        .or(_owner.fixture_binary.as_ref())
    {
        if std::fs::read_link(format!("/proc/{pid}/exe"))? != *binary {
            return Err(rejected());
        }
        return Ok(());
    }
    require_label(pid, expected)
}

fn require_live(pidfd:&OwnedFd) -> io::Result<()> {
    let mut poll = libc::pollfd {fd:pidfd.as_raw_fd(),events:libc::POLLIN,revents:0};
    if unsafe {libc::poll(&mut poll,1,0)} != 0 || poll.revents != 0 {return Err(rejected());}
    Ok(())
}
