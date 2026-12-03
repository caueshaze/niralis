// A listener is created only by the launcher. Its name is not authority;
// only a connection from the exact scope-confirmed PID and UID can proceed.
// No FD may be sent until scope, transaction, confirmation and recovery
// integration are complete.
struct DirectProbeListener {
    listener: std::os::unix::net::UnixListener,
    name: String,
    binding: [u8; 32],
}

impl DirectProbeListener {
    fn bind(binding: [u8; 32]) -> Result<Self, SessionError> {
        use std::os::linux::net::SocketAddrExt;
        let mut nonce = [0u8; 32];
        if unsafe { libc::getrandom(nonce.as_mut_ptr().cast(), nonce.len(), 0) }
            != nonce.len() as isize
        {
            return Err(SessionError::WorkerSpawnFailed);
        }
        let name = format!(
            "niralis-i1c-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
            .map_err(|_| SessionError::WorkerSpawnFailed)?;
        let listener = std::os::unix::net::UnixListener::bind_addr(&address)
            .map_err(|_| SessionError::WorkerSpawnFailed)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| SessionError::WorkerSpawnFailed)?;
        Ok(Self {
            listener,
            name,
            binding,
        })
    }

    fn wait_exact(
        &self, pid: u32, uid: u32, deadline: Instant, cancel: &crate::AttemptCancelState,
    ) -> Result<UnixStream, SessionError> {
        loop {
            if cancel.is_cancellation_requested() {
                return Err(SessionError::LoginCancelled);
            }
            let remaining = deadline.checked_duration_since(Instant::now())
                .ok_or(SessionError::WorkerTimedOut)?;
            let mut pollfd = libc::pollfd {
                fd: self.listener.as_raw_fd(), events: libc::POLLIN, revents: 0,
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
            return self.accept_exact(pid, uid);
        }
    }

    fn accept_exact(&self, pid: u32, uid: u32) -> Result<UnixStream, SessionError> {
        let (stream, _) = self
            .listener
            .accept()
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        verify_direct_peer(&stream, pid, uid)?;
        Ok(stream)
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
    Ok(())
}

#[cfg(test)]
mod direct_probe_tests {
    use super::*;
    fn pending_executable() -> crate::AttemptCancelState {
        let id = crate::AttemptCancelIdentity::new(12, 34).unwrap();
        let (state, _) = crate::AttemptCancelState::new(id);
        state.begin_operation(101).unwrap();
        let fd: std::os::fd::OwnedFd = tempfile::tempfile().unwrap().into();
        state.complete_executable_capture(101, fd, [9; 32]).unwrap();
        state.begin_reservation_with_executable(102).unwrap();
        state.complete_operation(102, true).unwrap();
        state.begin_spawn(103).unwrap();
        state.complete_spawn(103, true, Some(std::sync::Arc::new(|| {}))).unwrap();
        state
    }

    #[test]
    fn pidfd_liveness_refuses_missing_and_exited_processes() {
        assert!(LiveProbePidfd::open(0).is_err());
        let live = LiveProbePidfd::open(std::process::id()).unwrap();
        assert!(live.require_live().is_ok());
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pinned = LiveProbePidfd::open(child.id()).unwrap();
        assert!(pinned.require_live().is_ok());
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(pinned.require_live().is_err());
    }

    #[test]
    fn no_operational_scope_witness_can_be_created_yet() {
        assert!(require_live_scope_transfer_authorization().is_err());
    }

    #[test]
    fn direct_stream_confirms_exact_binding_but_keeps_disposal_indeterminate() {
        use std::io::Write;
        let state = pending_executable();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let fd = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            let confirmation = serde_json::json!({"version":7,"binding":vec![3; 32],"verity_measure":vec![9; 32],"probe_pid":pid});
            receiver.write_all(&serde_json::to_vec(&confirmation).unwrap()).unwrap();
            drop(fd);
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_ok());
        peer.join().unwrap();
        assert!(state.remote_executable_unconfirmed());
        // Reaping the worker cannot prove that a direct probe or an external
        // holder discarded all references.
        let worker_proof = CapabilityReapProof { identity: state.identity() };
        assert!(state.accept_capability_reap(worker_proof).is_err());
        assert!(state.remote_executable_unconfirmed());
        assert!(state.authorize_commit().is_err());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn failed_direct_send_is_indeterminate_and_never_retried() {
        let state = pending_executable();
        let (sender, receiver) = UnixStream::pair().unwrap();
        drop(receiver);
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], 1, Instant::now() + Duration::from_secs(1)).is_err());
        assert!(state.remote_executable_unconfirmed());
        let (retry, _receiver) = UnixStream::pair().unwrap();
        assert!(state.send_executable_to_probe(state.identity(), &retry, &[3; 32]).is_err());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn wrong_confirmation_keeps_remote_ownership_unconfirmed() {
        use std::io::Write;
        let state = pending_executable();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let fd = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            let bad = serde_json::json!({"version":7,"binding":vec![4; 32],"verity_measure":vec![9; 32],"probe_pid":pid});
            receiver.write_all(&serde_json::to_vec(&bad).unwrap()).unwrap();
            drop(fd);
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_err());
        peer.join().unwrap();
        assert!(state.remote_executable_unconfirmed());
    }

    #[test]
    fn failed_confirmation_closes_sender_socket_and_retains_uncertain_ownership() {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        let state = pending_executable();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let received = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            receiver.write_all(b"invalid confirmation").unwrap();
            receiver.shutdown(Shutdown::Write).unwrap();
            let mut byte = [0u8; 1];
            let sender_closed = receiver.read(&mut byte).unwrap() == 0;
            drop(received);
            sender_closed
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_err());
        assert!(peer.join().unwrap());
        assert!(state.remote_executable_unconfirmed());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn direct_confirmation_rejects_wrong_version_measure_pid_and_truncation() {
        use std::io::Write;
        let pid = std::process::id();
        let cases = [
            serde_json::json!({"version":6,"binding":vec![3;32],"verity_measure":vec![9;32],"probe_pid":pid}).to_string(),
            serde_json::json!({"version":7,"binding":vec![3;32],"verity_measure":vec![8;32],"probe_pid":pid}).to_string(),
            serde_json::json!({"version":7,"binding":vec![3;32],"verity_measure":vec![9;32],"probe_pid":pid + 1}).to_string(),
            "{\"version\":7".to_string(),
        ];
        for response in cases {
            let state = pending_executable();
            let (sender, mut receiver) = UnixStream::pair().unwrap();
            let peer = std::thread::spawn(move || {
                let fd = crate::capability_transport::receive(&receiver, &[3;32]).unwrap();
                receiver.write_all(response.as_bytes()).unwrap();
                drop(fd);
            });
            assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3;32], pid, Instant::now() + Duration::from_secs(2)).is_err());
            peer.join().unwrap();
            assert!(state.remote_executable_unconfirmed());
        }
    }

    #[test]
    fn connected_socket_checks_kernel_peer_credentials() {
        let (a, _b) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let uid = unsafe { libc::geteuid() };
        assert!(verify_direct_peer(&a, pid, uid).is_ok());
        assert!(verify_direct_peer(&a, pid + 1, uid).is_err());
        assert!(verify_direct_peer(&a, pid, uid.wrapping_add(1)).is_err());
    }

    #[test]
    fn rejects_wrong_or_missing_peer_identity() {
        assert!(direct_peer_matches(42, 1000, 42, 1000));
        assert!(!direct_peer_matches(42, 1000, 43, 1000));
        assert!(!direct_peer_matches(42, 1000, 42, 1001));
        assert!(!direct_peer_matches(0, 1000, 0, 1000));
    }
}
