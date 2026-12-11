// Test-only misbehaving supervisor child for NIR-I1C-SUPERVISOR S4: serves one
// clean rollback attempt, then faults on the second hello in a mode-selected
// way (unexpected SCM_RIGHTS, replayed first challenge, replayed terminal
// frame). Never linked into the production supervisor binary path: the
// fixture binary selects it only by explicit test argument.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_run_second_attempt_fault(mode: &str) -> io::Result<()> {
    let socket = unsafe { UnixDatagram::from_raw_fd(3) };
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    let parent = unsafe { libc::getppid() };
    if parent <= 1 { return Err(denied()); }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut peer as *mut libc::ucred).cast(), &mut len)
    } != 0 || len as usize != std::mem::size_of::<libc::ucred>() || peer.pid != parent { return Err(denied()); }
    let preflight = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if preflight.version != VERSION || preflight.kind != "preflight" || preflight.binding != bootstrap_binding() { return Err(denied()); }
    send(&socket, &Frame { version: VERSION, kind: "preflight-ready".into(), binding: preflight.binding, challenge: preflight.challenge })?;
    // Attempt 1: clean rollback terminal exchange.
    let hello = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if hello.kind != "hello" || !hello.binding.valid() { return Err(denied()); }
    let first_challenge = hello.challenge;
    send(&socket, &Frame { version: VERSION, kind: "ready".into(), binding: hello.binding.clone(), challenge: hello.challenge })?;
    let request = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    check(&request, "request-authority", &hello.binding, &request.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: "reserve-request".into(), binding: hello.binding.clone(), challenge: request.challenge })?;
    let result = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    check(&result, "authority-reserved", &hello.binding, &request.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: "authority-received".into(), binding: hello.binding.clone(), challenge: request.challenge })?;
    let rollback = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    check(&rollback, "request-rollback", &hello.binding, &rollback.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: "rollback-request".into(), binding: hello.binding.clone(), challenge: rollback.challenge })?;
    let ack = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    check(&ack, "rollback-released", &hello.binding, &rollback.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: "rollback-received".into(), binding: hello.binding.clone(), challenge: rollback.challenge })?;
    // Attempt 2 hello: fault instead of a valid ready.
    let Some(second) = receive_optional(&socket, parent as u32, peer.uid, peer.gid)? else { return Ok(()); };
    if second.kind != "hello" { return Err(denied()); }
    match mode {
        "rights" => {
            let file = std::fs::File::open("/dev/null")?;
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
            }
            if unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) } != 1 { return Err(denied()); }
        }
        "replay-challenge" => {
            send(&socket, &Frame { version: VERSION, kind: "ready".into(), binding: second.binding, challenge: first_challenge })?;
        }
        "terminal-replay" => {
            send(&socket, &Frame { version: VERSION, kind: "rollback-received".into(), binding: second.binding, challenge: second.challenge })?;
        }
        _ => return Err(denied()),
    }
    Ok(())
}

/// Isolated-process check (run by the fixture binary itself): an SCM_RIGHTS
/// frame arriving as the second attempt's hello reply is rejected and its
/// descriptor closed, leaving no fd leak beyond the dropped transport socket.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_rejects_second_attempt_rights_without_leak() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fault-rights-isolated".into(), attempt: 1, generation: 1 };
    let mut first = prestart_fixture_with_arg(&exe, "--fault-rights-second")?.bind(binding)?;
    first.request_authority()?;
    first.complete_authority(ProfileReservationOutcome::Reserved)?;
    let identity = crate::AttemptCancelIdentity::new(1, 1).map_err(|_| denied())?;
    first.request_rollback(ProfileRollbackDisposalProof::pre_capture_untainted(identity), None)?;
    first.complete_rollback(true)?;
    let transport = first.into_transport()?;
    let count = || std::fs::read_dir("/proc/self/fd").map(|d| d.count()).map_err(|_| denied());
    let before = count()?;
    let second = AttemptBinding { seat: "seat0".into(), lifecycle: "fault-rights-isolated-2".into(), attempt: 2, generation: 1 };
    if transport.bind_attempt(second).is_ok() { return Err(denied()); }
    if count()? + 1 != before { return Err(denied()); }
    Ok(())
}
