impl Candidate {
    pub fn pid(&self) -> u32 { self.child.id() }
    pub fn request_authority(&mut self) -> io::Result<AuthenticatedProfileRequest> {
        self.authenticated_authority(ProfileOperation::Reserve)
    }
    pub fn query_authority(&mut self) -> io::Result<AuthenticatedProfileRequest> {
        self.authenticated_authority(ProfileOperation::Query)
    }
    fn authenticated_authority(&mut self, operation: ProfileOperation) -> io::Result<AuthenticatedProfileRequest> {
        if self.pending_challenge.is_some() || std::mem::replace(&mut self.authority_requested, true) {
            return Err(denied());
        }
        let (kind, reply_kind) = match operation {
            ProfileOperation::Reserve => ("request-authority", "reserve-request"),
            ProfileOperation::Query => ("query-authority", "query-request"),
        };
        let challenge = self.exchange(kind, reply_kind)?;
        self.pending_challenge = Some(challenge);
        Ok(AuthenticatedProfileRequest { binding: self.binding.clone(), operation })
    }
    pub fn complete_authority(&mut self, outcome: ProfileReservationOutcome) -> io::Result<()> {
        let challenge = self.pending_challenge.take().ok_or_else(denied)?;
        let kind = match outcome {
            ProfileReservationOutcome::Reserved => "authority-reserved",
            ProfileReservationOutcome::Retained => "authority-retained",
            ProfileReservationOutcome::Unavailable => "authority-unavailable",
            ProfileReservationOutcome::Indeterminate => "authority-indeterminate",
        };
        self.complete_exchange(kind, "authority-received", challenge)
    }
    pub fn request_capture_intent(&mut self) -> io::Result<AuthenticatedProfileCaptureIntentRequest> {
        if !self.authority_requested
            || self.pending_challenge.is_some()
            || self.rollback_requested
            || std::mem::replace(&mut self.capture_intent_requested, true)
        {
            return Err(denied());
        }
        let challenge = self.exchange("request-capture-intent", "capture-intent-request")?;
        self.pending_challenge = Some(challenge);
        Ok(AuthenticatedProfileCaptureIntentRequest { binding: self.binding.clone() })
    }
    pub fn complete_capture_intent(&mut self, authorized: bool) -> io::Result<()> {
        let challenge = self.pending_challenge.take().ok_or_else(denied)?;
        let kind = if authorized { "capture-intent-authorized" } else { "capture-intent-rejected" };
        self.complete_exchange(kind, "capture-intent-received", challenge)
    }
    pub fn request_rollback(
        &mut self,
        proof: ProfileRollbackDisposalProof,
        ticket: Option<niralis_discovery::ProfileCaptureTicket>,
    ) -> io::Result<AuthenticatedProfileRollbackRequest> {
        if !self.authority_requested
            || self.pending_challenge.is_some()
            || proof.attempt_id() != self.binding.attempt
            || std::mem::replace(&mut self.rollback_requested, true)
        {
            return Err(denied());
        }
        let challenge = self.exchange("request-rollback", "rollback-request")?;
        self.pending_challenge = Some(challenge);
        Ok(AuthenticatedProfileRollbackRequest { binding: self.binding.clone(), proof, ticket })
    }
    pub fn complete_rollback(&mut self, released: bool) -> io::Result<()> {
        let challenge = self.pending_challenge.take().ok_or_else(denied)?;
        let kind = if released { "rollback-released" } else { "rollback-retained" };
        self.complete_exchange(kind, "rollback-received", challenge)
    }
    fn exchange(&mut self, kind: &str, reply_kind: &str) -> io::Result<[u8; 32]> {
        self.require_alive()?;
        let mut challenge = [0u8; 32];
        if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize {
            return Err(denied());
        }
        send(&self.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.socket, self.child.id(), self.uid, self.gid)?;
        check(&reply, reply_kind, &self.binding, &challenge)?;
        self.require_alive()?;
        Ok(challenge)
    }
    fn complete_exchange(&mut self, kind: &str, reply_kind: &str, challenge: [u8; 32]) -> io::Result<()> {
        self.require_alive()?;
        send(&self.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.socket, self.child.id(), self.uid, self.gid)?;
        check(&reply, reply_kind, &self.binding, &challenge)?;
        self.require_alive()
    }
    pub fn require_alive(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() { return Err(denied()); }
        Ok(())
    }
    pub fn disconnect(mut self) { let _ = self.socket.shutdown(std::net::Shutdown::Both); let _ = self.child.kill(); let _ = self.child.wait(); }
    pub fn disconnect_and_wait(mut self) -> io::Result<()> {
        self.socket.shutdown(std::net::Shutdown::Both)?;
        let end = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            if self.child.try_wait()?.is_some() { return Ok(()); }
            if std::time::Instant::now() >= end { return Err(denied()); }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn strict_status_ok(status: &str, uid: u32, gid: u32) -> bool {
    let mut seen = std::collections::BTreeMap::new();
    for line in status.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if ["Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs"].contains(&key)
                && seen.insert(key, value.trim()).is_some()
            {
                return false;
            }
        }
    }
    let ids = |key: &str, expected: u32| seen.get(key).is_some_and(|s| {
        let values: Vec<_> = s.split_whitespace().map(str::parse::<u32>).collect();
        values.len() == 4 && values.iter().all(|v| *v == Ok(expected))
    });
    ids("Uid", uid) && ids("Gid", gid) && seen.get("Groups") == Some(&"")
        && ["CapInh", "CapPrm", "CapEff", "CapAmb"].iter().all(|key| seen.get(key).is_some_and(|v| u64::from_str_radix(v, 16) == Ok(0)))
        && seen.get("NoNewPrivs") == Some(&"1")
}

struct StartupQuiescence { previous: libc::sigset_t }
impl Drop for StartupQuiescence {
    fn drop(&mut self) { unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut()); } }
}
fn exactly_one_thread() -> io::Result<bool> {
    let mut count = 0usize;
    for entry in std::fs::read_dir("/proc/self/task")? {
        let _ = entry?;
        count = count.checked_add(1).ok_or_else(denied)?;
    }
    Ok(count == 1)
}
fn startup_quiescence() -> io::Result<StartupQuiescence> {
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        if libc::sigfillset(&mut all) != 0 || libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut previous) != 0 { return Err(denied()); }
        let guard = StartupQuiescence { previous };
        if !exactly_one_thread()? { return Err(denied()); }
        for entry in std::fs::read_dir("/proc/self/fd")? {
            let fd: libc::c_int = entry?.file_name().to_str().ok_or_else(denied)?.parse().map_err(|_| denied())?;
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut stat) != 0 { return Err(denied()); }
            if stat.st_mode & libc::S_IFMT == libc::S_IFREG { return Err(denied()); }
        }
        if !exactly_one_thread()? { return Err(denied()); }
        Ok(guard)
    }
}

pub fn prestart_confined(path: &Path, uid: u32, gid: u32) -> io::Result<UnboundCandidate> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::os::unix::fs::MetadataExt;
    static ATTEMPTED: AtomicBool = AtomicBool::new(false);
    if ATTEMPTED.swap(true, Ordering::SeqCst) { return Err(denied()); }
    if uid == 0 || gid == 0 || uid == unsafe { libc::geteuid() } || gid == unsafe { libc::getegid() } || !path.is_absolute() { return Err(denied()); }
    let mut part = Some(path);
    let mut executable = true;
    while let Some(node) = part {
        let m = std::fs::symlink_metadata(node)?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0
            || (executable && (!m.is_file() || m.mode() & 0o111 == 0))
            || (!executable && !m.is_dir()) { return Err(denied()); }
        executable = false;
        part = node.parent();
    }
    let _quiescence = startup_quiescence()?;
    prestart(path, uid, gid, true, false)
}

fn require_supervisor_domain(pid: u32) -> io::Result<()> {
    use std::ffi::CStr;
    let lib = unsafe { libloading::Library::new("libselinux.so.1") }.map_err(|_| denied())?;
    unsafe {
        let enabled = lib.get::<unsafe extern "C" fn() -> libc::c_int>(b"is_selinux_enabled\0").map_err(|_| denied())?;
        let enforce = lib.get::<unsafe extern "C" fn() -> libc::c_int>(b"security_getenforce\0").map_err(|_| denied())?;
        let get = lib.get::<unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> libc::c_int>(b"getpidcon\0").map_err(|_| denied())?;
        let free = lib.get::<unsafe extern "C" fn(*mut libc::c_char)>(b"freecon\0").map_err(|_| denied())?;
        if enabled() != 1 || enforce() != 1 { return Err(denied()); }
        let mut raw = std::ptr::null_mut();
        if get(pid as libc::pid_t, &mut raw) != 0 || raw.is_null() {
            if !raw.is_null() { free(raw); }
            return Err(denied());
        }
        let bytes = CStr::from_ptr(raw).to_bytes();
        let good = bytes.len() <= 4096 && std::str::from_utf8(bytes).ok().is_some_and(|label| {
            let f: Vec<_> = label.splitn(4, ':').collect();
            f.len() == 4 && f.iter().all(|x| !x.is_empty()) && f[2] == "niralis_i1c_supervisor_t" && !label.bytes().any(|b| b.is_ascii_control())
        });
        free(raw);
        if !good { return Err(denied()); }
    }
    Ok(())
}

fn prestart(path: &Path, uid: u32, gid: u32, strict: bool, wrong_version: bool) -> io::Result<UnboundCandidate> {
    if !path.is_absolute() { return Err(denied()); }
    let (parent, child_socket) = UnixDatagram::pair()?;
    enable_credentials(&parent)?; enable_credentials(&child_socket)?;
    parent.set_read_timeout(Some(Duration::from_secs(3)))?;
    let source = child_socket.as_raw_fd();
    let mut command = Command::new(path);
    command.env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if strict { command.arg("strict"); }
    unsafe { command.pre_exec(move || {
        if strict && (libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0) {
            return Err(io::Error::last_os_error());
        }
        if libc::dup2(source, 3) < 0 { return Err(io::Error::last_os_error()); }
        if libc::fcntl(3, libc::F_SETFD, 0) < 0 { return Err(io::Error::last_os_error()); }
        if libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) != 0 { return Err(io::Error::last_os_error()); }
        Ok(())
    }); }
    let process = command.spawn()?;
    drop(child_socket);
    let mut candidate = UnboundCandidate { child: Some(process), socket: Some(parent), uid, gid, strict };
    let binding = bootstrap_binding();
    let mut challenge = [0u8; 32];
    if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
    let child = candidate.child.as_mut().ok_or_else(denied)?;
    let socket = candidate.socket.as_ref().ok_or_else(denied)?;
    send(socket, &Frame { version: if wrong_version { VERSION + 1 } else { VERSION }, kind: "preflight".into(), binding: binding.clone(), challenge })?;
    let response = receive(socket, child.id(), uid, gid)?;
    check(&response, "preflight-ready", &binding, &challenge)?;
    if strict {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
        if status.len() > 65536 || !strict_status_ok(&status, uid, gid) { return Err(denied()); }
        require_supervisor_domain(child.id())?;
    }
    if child.try_wait()?.is_some() { return Err(denied()); }
    Ok(candidate)
}

fn bootstrap_binding() -> AttemptBinding {
    AttemptBinding { seat: "preflight".into(), lifecycle: "preflight".into(), attempt: 1, generation: 1 }
}

pub struct UnboundCandidate { child: Option<Child>, socket: Option<UnixDatagram>, uid: u32, gid: u32, strict: bool }
impl Drop for UnboundCandidate {
    fn drop(&mut self) { if let Some(child) = self.child.as_mut() { let _ = child.kill(); let _ = child.wait(); } }
}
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
            pending_challenge: None,
        })
    }
}
