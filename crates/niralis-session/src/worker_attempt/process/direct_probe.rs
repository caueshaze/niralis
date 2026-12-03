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

#[cfg(test)]
mod direct_probe_tests {
    use super::*;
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
