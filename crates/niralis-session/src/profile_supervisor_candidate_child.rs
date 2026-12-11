#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_validate_frame(version: u32, kind: &str, received: AttemptBinding, expected: &AttemptBinding, challenge: [u8; 32], expected_challenge: &[u8; 32]) -> io::Result<()> {
    check(&Frame { version, kind: kind.to_owned(), binding: received, challenge }, "ready", expected, expected_challenge)
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_wrong_sender_is_rejected() -> io::Result<()> {
    let (receiver, sender) = UnixDatagram::pair()?;
    enable_credentials(&receiver)?;
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "wrong-peer".into(), attempt: 1, generation: 1 };
    send(&sender, &Frame { version: VERSION, kind: "hello".into(), binding: b, challenge: [0; 32] })?;
    if receive(&receiver, std::process::id() + 1, unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_ok() { return Err(denied()); }
    Ok(())
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_rejects_rights_without_leak() -> io::Result<()> {
    let (receiver, sender) = UnixDatagram::pair()?;
    enable_credentials(&receiver)?;
    let file = std::fs::File::open("/dev/null")?;
    let count_fds = || -> io::Result<usize> { Ok(std::fs::read_dir("/proc/self/fd")?.count()) };
    let before = count_fds()?;
    let mut byte = [42u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0u64; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov; msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() { return Err(denied()); }
        (*c).cmsg_level = libc::SOL_SOCKET; (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), file.as_raw_fd());
        if libc::sendmsg(sender.as_raw_fd(), &msg, 0) != 1 { return Err(denied()); }
    }
    if receive(&receiver, std::process::id(), unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_ok()
        || count_fds()? != before { return Err(denied()); }
    Ok(())
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_status_is_separated(status: &str, uid: u32, gid: u32) -> bool { strict_status_ok(status, uid, gid) }
#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_quiescence_rejects_open_regular_file() -> io::Result<()> {
    let _open = std::fs::File::open("/proc/self/exe")?;
    if startup_quiescence().is_ok() { return Err(denied()); }
    Ok(())
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_quiescence_rejects_other_threads() -> io::Result<()> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || { let _ = ready_tx.send(()); let _ = stop_rx.recv(); });
    ready_rx.recv().map_err(|_| denied())?;
    let rejected = !exactly_one_thread()? && startup_quiescence().is_err();
    let _ = stop_tx.send(());
    worker.join().map_err(|_| denied())?;
    if rejected { Ok(()) } else { Err(denied()) }
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_fixture(path: &Path) -> io::Result<UnboundCandidate> {
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, false, None)
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_fixture_with_arg(path: &Path, arg: &str) -> io::Result<UnboundCandidate> {
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, false, Some(arg))
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_wrong_version_fixture(path: &Path) -> io::Result<UnboundCandidate> {
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, true, None)
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_fixture(path: &Path, binding: AttemptBinding) -> io::Result<Candidate> {
    if !binding.valid() { return Err(denied()); }
    prestart_fixture(path)?.bind(binding)
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_for_profile_fixture(path: Option<&Path>, profile: bool, binding: AttemptBinding) -> io::Result<Option<Candidate>> {
    if !profile { return Ok(None); }
    path.map(|p| spawn_fixture(p, binding)).transpose()
}
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_confined_candidate(path: &Path, binding: AttemptBinding, uid: u32, gid: u32) -> io::Result<Candidate> {
    if uid == 0 || gid == 0 || uid == unsafe { libc::geteuid() } || gid == unsafe { libc::getegid() } || !binding.valid() { return Err(denied()); }
    prestart(path, uid, gid, true, false, None)?.bind(binding)
}

pub fn run_profile_supervisor_child() -> io::Result<()> { run_child(true) }
#[cfg(feature = "supervisor-test-fixtures")]
pub fn run_fixture_child() -> io::Result<()> { run_child(std::env::args().nth(1).as_deref() == Some("strict")) }

fn run_child(strict: bool) -> io::Result<()> {
    let socket = unsafe { UnixDatagram::from_raw_fd(3) };
    if strict {
        let mut empty: libc::sigset_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigemptyset(&mut empty) } != 0 || unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) } != 0 { return Err(denied()); }
        let (mut ruid, mut euid, mut suid) = (0, 0, 0);
        let (mut rgid, mut egid, mut sgid) = (0, 0, 0);
        if unsafe { libc::getresuid(&mut ruid, &mut euid, &mut suid) } != 0 || unsafe { libc::getresgid(&mut rgid, &mut egid, &mut sgid) } != 0
            || ruid == 0 || ruid != euid || euid != suid || rgid != egid || egid != sgid
            || unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 { return Err(denied()); }
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 { return Err(denied()); }
    }
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    for fd in 4..1024 { if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 { return Err(denied()); } }
    let parent = unsafe { libc::getppid() };
    if parent <= 1 { return Err(denied()); }
    if strict && (unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) } != 0 || unsafe { libc::getppid() } != parent) { return Err(denied()); }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut peer as *mut libc::ucred).cast(), &mut len) } != 0
        || len as usize != std::mem::size_of::<libc::ucred>() || peer.pid != parent { return Err(denied()); }
    let preflight = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if preflight.version != VERSION || preflight.kind != "preflight" || preflight.binding != bootstrap_binding() { return Err(denied()); }
    send(&socket, &Frame { version: VERSION, kind: "preflight-ready".into(), binding: preflight.binding, challenge: preflight.challenge })?;
    // The timeout guards only the preflight handshake. Afterwards the
    // parent either speaks, closes the socket (EOF), or dies (PDEATHSIG in
    // strict mode); a persistent supervisor must not time out between
    // attempts, including under the non-strict fixture child.
    socket.set_read_timeout(None)?;
    // One hello per attempt. A clean terminal exchange (handoff or rollback
    // ack) forgets the binding and awaits the next hello; EOF, a non-reserved
    // authority outcome, or any protocol error ends this process. State that
    // belongs to an attempt lives only in this loop iteration.
    loop {
        let Some(hello) = receive_optional(&socket, parent as u32, peer.uid, peer.gid)? else { return Ok(()); };
        if hello.version != VERSION || hello.kind != "hello" || !hello.binding.valid() { return Err(denied()); }
        send(&socket, &Frame { version: VERSION, kind: "ready".into(), binding: hello.binding.clone(), challenge: hello.challenge })?;
        let Some(request) = receive_optional(&socket, parent as u32, peer.uid, peer.gid)? else { return Ok(()); };
        let reply_kind = match request.kind.as_str() { "request-authority" => "reserve-request", "query-authority" => "query-request", _ => return Err(denied()) };
        check(&request, &request.kind, &hello.binding, &request.challenge)?;
        send(&socket, &Frame { version: VERSION, kind: reply_kind.into(), binding: hello.binding.clone(), challenge: request.challenge })?;
        let result = receive(&socket, parent as u32, peer.uid, peer.gid)?;
        if !matches!(result.kind.as_str(), "authority-reserved" | "authority-retained" | "authority-unavailable" | "authority-indeterminate") { return Err(denied()); }
        check(&result, &result.kind, &hello.binding, &request.challenge)?;
        send(&socket, &Frame { version: VERSION, kind: "authority-received".into(), binding: hello.binding.clone(), challenge: request.challenge })?;
        if request.kind != "request-authority" || result.kind != "authority-reserved" { return Ok(()); }
        let mut intent_done = false;
        let mut terminal = false;
        while let Some(next) = receive_optional(&socket, parent as u32, peer.uid, peer.gid)? {
            match next.kind.as_str() {
                "request-capture-intent" if !intent_done => {
                    check(&next, "request-capture-intent", &hello.binding, &next.challenge)?;
                    intent_done = true;
                    send(&socket, &Frame { version: VERSION, kind: "capture-intent-request".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                    let ack = receive(&socket, parent as u32, peer.uid, peer.gid)?;
                    if !matches!(ack.kind.as_str(), "capture-intent-authorized" | "capture-intent-rejected") { return Err(denied()); }
                    check(&ack, &ack.kind, &hello.binding, &next.challenge)?;
                    send(&socket, &Frame { version: VERSION, kind: "capture-intent-received".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                }
                "request-launch-handoff" if intent_done => {
                    check(&next, "request-launch-handoff", &hello.binding, &next.challenge)?;
                    send(&socket, &Frame { version: VERSION, kind: "launch-handoff-request".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                    let ack = receive(&socket, parent as u32, peer.uid, peer.gid)?;
                    check(&ack, "launch-handoff-issued", &hello.binding, &next.challenge)?;
                    send(&socket, &Frame { version: VERSION, kind: "launch-handoff-received".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                    terminal = true;
                    break;
                }
                // Terminal for this child on either ack; the parent and
                // coordinator refuse transport reuse after a retained ack.
                "request-rollback" => {
                    check(&next, "request-rollback", &hello.binding, &next.challenge)?;
                    send(&socket, &Frame { version: VERSION, kind: "rollback-request".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                    let ack = receive(&socket, parent as u32, peer.uid, peer.gid)?;
                    if !matches!(ack.kind.as_str(), "rollback-released" | "rollback-retained") { return Err(denied()); }
                    check(&ack, &ack.kind, &hello.binding, &next.challenge)?;
                    send(&socket, &Frame { version: VERSION, kind: "rollback-received".into(), binding: hello.binding.clone(), challenge: next.challenge })?;
                    terminal = true;
                    break;
                }
                _ => return Err(denied()),
            }
        }
        if !terminal { return Ok(()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> AttemptBinding { AttemptBinding { seat: "seat0".into(), lifecycle: "test".into(), attempt: 7, generation: 2 } }
    #[test]
    fn bad_version_kind_attempt_and_challenge_are_rejected() {
        let b = binding(); let challenge = [7; 32];
        let mut f = Frame { version: VERSION, kind: "ready".into(), binding: b.clone(), challenge };
        assert!(check(&f, "ready", &b, &challenge).is_ok());
        f.version += 1; assert!(check(&f, "ready", &b, &challenge).is_err()); f.version = VERSION;
        f.kind = "mutate".into(); assert!(check(&f, "ready", &b, &challenge).is_err()); f.kind = "ready".into();
        f.binding.attempt += 1; assert!(check(&f, "ready", &b, &challenge).is_err()); f.binding = b.clone();
        f.challenge[0] ^= 1; assert!(check(&f, "ready", &b, &challenge).is_err());
    }
    #[test]
    fn wrong_kernel_credentials_are_rejected() {
        let (a,b) = UnixDatagram::pair().unwrap(); enable_credentials(&a).unwrap();
        send(&b, &Frame { version: VERSION, kind: "hello".into(), binding: binding(), challenge: [1;32] }).unwrap();
        assert!(receive(&a, std::process::id() + 1, unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_err());
    }
}
