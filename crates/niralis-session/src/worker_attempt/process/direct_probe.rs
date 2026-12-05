// A listener is created only by the launcher. Its name is not authority;
// only a connection from the exact scope-confirmed PID and UID can proceed.
// No FD may be sent until scope, transaction, confirmation and recovery
// integration are complete.
struct DirectProbeListener {
    listener: Option<std::os::unix::net::UnixListener>,
    name: String,
    binding: [u8; 32],
}

impl DirectProbeListener {
    fn bind(binding: [u8; 32]) -> Result<Self, SessionError> {
        use std::os::linux::net::SocketAddrExt;
        let mut nonce = [0u8; 32];
        let random_bytes = unsafe { libc::getrandom(nonce.as_mut_ptr().cast(), nonce.len(), 0) };
        if random_bytes != nonce.len() as isize {
            let error = std::io::Error::last_os_error();
            tracing::error!(
                operation = "getrandom",
                requested = nonce.len(),
                returned = random_bytes,
                errno = ?error.raw_os_error(),
                error = %error,
                "failed to prepare direct-probe listener"
            );
            return Err(SessionError::WorkerSpawnFailed);
        }
        let name = format!(
            "niralis-i1c-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
            .map_err(|error| {
                tracing::error!(
                    operation = "abstract_address",
                    error = %error,
                    "failed to prepare direct-probe listener"
                );
                SessionError::WorkerSpawnFailed
            })?;
        let listener = std::os::unix::net::UnixListener::bind_addr(&address).map_err(|error| {
            tracing::error!(
                operation = "bind_abstract_unix_listener",
                errno = ?error.raw_os_error(),
                error = %error,
                "failed to prepare direct-probe listener"
            );
            SessionError::WorkerSpawnFailed
        })?;
        listener.set_nonblocking(true).map_err(|error| {
            tracing::error!(
                operation = "set_nonblocking",
                errno = ?error.raw_os_error(),
                error = %error,
                "failed to prepare direct-probe listener"
            );
            SessionError::WorkerSpawnFailed
        })?;
        Ok(Self {
            listener: Some(listener),
            name,
            binding,
        })
    }

    fn wait_exact(
        &mut self, pid: u32, uid: u32, deadline: Instant, cancel: &crate::AttemptCancelState,
    ) -> Result<UnixStream, SessionError> {
        // Consume this object's listener even on cancellation or error.
        // This does not establish that no duplicate listener exists or prove
        // ownership of the accepted peer end.
        let listener = self.listener.take().ok_or(SessionError::WorkerRecoveryIncomplete)?;
        loop {
            if cancel.is_cancellation_requested() {
                return Err(SessionError::LoginCancelled);
            }
            let remaining = deadline.checked_duration_since(Instant::now())
                .ok_or(SessionError::WorkerTimedOut)?;
            let mut pollfd = libc::pollfd {
                fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0,
            };
            let timeout_ms = remaining.as_millis().clamp(1, 50) as i32;
            let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
            if result < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(SessionError::WorkerIoFailed);
            }
            if result == 0 { continue; }
            if pollfd.revents & libc::POLLIN == 0 {
                return Err(SessionError::WorkerIoFailed);
            }
            if cancel.is_cancellation_requested() {
                return Err(SessionError::LoginCancelled);
            }
            let (stream, _) = listener.accept().map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
            verify_direct_peer(&stream, pid, uid)?;
            return Ok(stream);
        }
    }
}

fn verify_direct_peer(stream: &UnixStream, pid: u32, uid: u32) -> Result<(), SessionError> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<libc::ucred>()
        || !direct_peer_matches(pid, uid, cred.pid, cred.uid)
    {
        return Err(SessionError::WorkerProtocolFailed);
    }
    Ok(())
}

fn direct_peer_matches(
    expected_pid: u32,
    expected_uid: u32,
    pid: libc::pid_t,
    uid: libc::uid_t,
) -> bool {
    expected_pid != 0 && pid > 0 && pid as u32 == expected_pid && uid == expected_uid
}

// Hold a kernel reference to the process while the supervisor revalidates the
// persisted attempt and while policy is queried. This is a liveness guard,
// not proof of confinement, socket exclusivity, or global FD disposal.
struct LiveProbePidfd(std::os::fd::OwnedFd);
impl LiveProbePidfd {
    fn open(pid: u32) -> Result<Self, SessionError> {
        use std::os::fd::FromRawFd;
        if pid == 0 || pid > i32::MAX as u32 { return Err(SessionError::WorkerRecoveryIncomplete); }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if fd < 0 { return Err(SessionError::WorkerRecoveryIncomplete); }
        let guard = Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) });
        guard.require_live()?;
        Ok(guard)
    }
    fn require_live(&self) -> Result<(), SessionError> {
        let mut pfd = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc != 0 || pfd.revents != 0 { return Err(SessionError::WorkerRecoveryIncomplete); }
        Ok(())
    }
}

// This witness must ultimately come from revalidating the persisted scope and
// the live, non-reused process identity. SO_PEERCRED alone cannot create it.
struct DirectScopeTransferAuthorization(());
fn require_live_scope_transfer_authorization() -> Result<DirectScopeTransferAuthorization, SessionError> {
    Err(SessionError::WorkerRecoveryIncomplete)
}

#[cfg(feature = "supervisor-test-fixtures")]
fn require_fixture_scope_transfer_authorization() -> DirectScopeTransferAuthorization {
    DirectScopeTransferAuthorization(())
}

fn gate_direct_probe_transfer(
    peer: UnixStream,
    cancel: &crate::AttemptCancelState,
    binding: &[u8; 32],
    session_pid: u32,
    deadline: Instant,
    allow_fixture_direct_probe: bool,
) -> Result<(), SessionError> {
    #[cfg(feature = "supervisor-test-fixtures")]
    if allow_fixture_direct_probe {
        let authorization = require_fixture_scope_transfer_authorization();
        transfer_and_confirm_direct_probe(
            peer,
            authorization,
            cancel,
            binding,
            session_pid,
            deadline,
        )?;
        return cancel
            .dispose_local_after_probe_send(cancel.identity())
            .map_err(|_| SessionError::WorkerRecoveryIncomplete);
    }
    let _ = allow_fixture_direct_probe;
    let authorization = require_live_scope_transfer_authorization()?;
    transfer_and_confirm_direct_probe(peer, authorization, cancel, binding, session_pid, deadline)?;
    // Even confirmation does not prove safe disposal or enable production.
    Err(SessionError::WorkerRecoveryIncomplete)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectProbeConfirmation {
    version: u32,
    binding: [u8; 32],
    verity_measure: [u8; 32],
    probe_pid: u32,
}

fn transfer_and_confirm_direct_probe(
    mut stream: UnixStream, _authorization: DirectScopeTransferAuthorization,
    state: &crate::AttemptCancelState, binding: &[u8; 32], pid: u32,
    deadline: Instant,
) -> Result<(), SessionError> {
    use std::io::Read;
    let measure = state.send_executable_to_probe(state.identity(), &stream, binding)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    // A successful send and a valid confirmation still do not prove disposal.
    stream.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 512];
    loop {
        if state.is_cancellation_requested() { return Err(SessionError::LoginCancelled); }
        if Instant::now() >= deadline { return Err(SessionError::WorkerTimedOut); }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() + n > 4096 { return Err(SessionError::WorkerProtocolFailed); }
                bytes.extend_from_slice(&buffer[..n]);
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
            Err(_) => return Err(SessionError::WorkerRecoveryIncomplete),
        }
    }
    let confirmation: DirectProbeConfirmation = serde_json::from_slice(&bytes)
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    if confirmation.version != 7 || confirmation.binding != *binding
        || confirmation.verity_measure != measure || confirmation.probe_pid != pid {
        return Err(SessionError::WorkerProtocolFailed);
    }
    state.bind_direct_probe_identity(state.identity(), binding, &measure, pid)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    Ok(())
}

include!("direct_probe_p2.rs");
