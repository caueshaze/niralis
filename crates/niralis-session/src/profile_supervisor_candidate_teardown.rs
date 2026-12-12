/// Default bound for explicit supervisor teardown (NIR-I1C-SUPERVISOR-WEDGE
/// remediation of review findings B1/B2). `Closed` latching in the daemon
/// never waits for this bound to declare the profile path closed; the bound
/// only limits how long teardown waits to *confirm* the child exit was
/// reaped before handing the handle to the deferred reaper.
pub const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(4);

/// Poll `try_wait` for at most `timeout`, sending SIGKILL on the first
/// iteration. Returns true only once the child exit has been observed
/// (reaped). AF_UNIX datagram shutdown does not wake a blocked receiver,
/// so no cooperative EOF grace is awaited: the child is either already
/// exiting (first poll observes it) or blocked awaiting a frame and only
/// the signal ends it. A `try_wait` error (e.g. ECHILD) is not proof of
/// reap: return false promptly and let the deferred reaper surface the
/// same error in its log instead of polling for the whole bound.
fn reap_bounded(child: &mut Child, timeout: Duration) -> bool {
    let start = std::time::Instant::now();
    let mut killed = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    pid = child.id(),
                    %error,
                    "profile supervisor reap poll failed; handing child to deferred reaper"
                );
                return false;
            }
        }
        if !killed {
            let _ = child.kill();
            killed = true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Explicit posterior collection for a child whose exit was not confirmed
/// reaped within the teardown bound. The detached reaper thread owns the
/// `Child` handle and blocks in `wait()` until the kernel reports the exit
/// (or the wait itself fails); both outcomes are logged with the pid.
/// Ownership is never silently abandoned: if the thread cannot be spawned
/// the pid is logged at error level so the still-unreaped child remains
/// attributable to the operator until daemon exit (init reaps survivors).
fn spawn_deferred_reaper(mut child: Child) {
    let pid = child.id();
    let spawned = std::thread::Builder::new()
        .name("niralis-supervisor-reaper".into())
        .spawn(move || match child.wait() {
            Ok(status) => tracing::warn!(
                pid,
                ?status,
                "profile supervisor reaped by deferred reaper after teardown timeout"
            ),
            Err(error) => tracing::error!(
                pid,
                %error,
                "deferred reap of profile supervisor failed"
            ),
        });
    if let Err(error) = spawned {
        tracing::error!(
            pid,
            %error,
            "could not spawn deferred supervisor reaper; child exit unconfirmed"
        );
    }
}

/// Log a teardown that did not confirm the reap. Callers that already
/// latched fail-closed state (Closed) must use this instead of discarding
/// the result with `let _ =`, so a timeout is always observable.
fn log_teardown_failure(pid: Option<u32>, result: io::Result<()>) {
    if let Err(error) = result {
        tracing::warn!(
            pid = ?pid,
            %error,
            "profile supervisor teardown timed out; deferred reaper owns child collection"
        );
    }
}

impl UnboundCandidate {
    /// Explicit bounded teardown of a never-bound supervisor child (it may
    /// still be blocked awaiting its first hello frame, where closing the
    /// socket alone never wakes it). The parent socket is closed before
    /// the reap wait, regardless of the wait outcome. Ok only once the
    /// exit is reaped; on timeout the child moves to the deferred reaper
    /// and Err is returned for the caller to stay fail-closed. Socket
    /// closed, process ended (SIGKILL sent) and process reaped are three
    /// distinct facts; only the last one yields Ok.
    pub fn disconnect_and_wait(self) -> io::Result<()> {
        self.disconnect_and_wait_inner(TEARDOWN_TIMEOUT)
    }

    /// Bounded teardown with a caller-chosen bound. Production callers use
    /// `disconnect_and_wait` (default bound); the coordinator passes its
    /// configured bound and deterministic tests pass a zero bound to reach
    /// the timeout branch without a stuck process.
    pub fn disconnect_and_wait_with_timeout(self, timeout: Duration) -> io::Result<()> {
        self.disconnect_and_wait_inner(timeout)
    }

    fn disconnect_and_wait_inner(mut self, timeout: Duration) -> io::Result<()> {
        let Some(mut child) = self.child.take() else { return Ok(()); };
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
            drop(socket);
        }
        if reap_bounded(&mut child, timeout) {
            Ok(())
        } else {
            spawn_deferred_reaper(child);
            Err(denied())
        }
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn socket_fd_for_test(&self) -> Option<std::os::fd::RawFd> {
        self.socket.as_ref().map(AsRawFd::as_raw_fd)
    }
}

impl CandidateTransport {
    /// Explicit bounded teardown of the persistent transport. The parent
    /// socket descriptor is closed before the reap wait, regardless of the
    /// wait outcome (B1: `shutdown` alone never closes the fd, and
    /// forgetting the whole transport suppressed the socket `Drop`). Ok
    /// only once the child exit is reaped; on timeout the child moves to
    /// the deferred reaper and Err is returned.
    pub fn disconnect_and_wait(self) -> io::Result<()> {
        self.disconnect_and_wait_inner(TEARDOWN_TIMEOUT)
    }

    /// Bounded teardown with a caller-chosen bound; see
    /// `UnboundCandidate::disconnect_and_wait_with_timeout`.
    pub fn disconnect_and_wait_with_timeout(self, timeout: Duration) -> io::Result<()> {
        self.disconnect_and_wait_inner(timeout)
    }

    fn disconnect_and_wait_inner(self, timeout: Duration) -> io::Result<()> {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: each field is moved out exactly once via ptr::read and
        // ManuallyDrop prevents CandidateTransport::drop from running, so
        // nothing is used-after-move or double-dropped. The remaining
        // fields are Copy scalars with no Drop.
        let mut child = unsafe { std::ptr::read(&this.child) };
        let socket = unsafe { std::ptr::read(&this.socket) };
        let shutdown = socket.shutdown(std::net::Shutdown::Both);
        drop(socket);
        if reap_bounded(&mut child, timeout) {
            shutdown?;
            Ok(())
        } else {
            if let Err(error) = shutdown {
                tracing::warn!(
                    pid = child.id(),
                    %error,
                    "profile supervisor socket shutdown failed during timed-out teardown"
                );
            }
            spawn_deferred_reaper(child);
            Err(denied())
        }
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn socket_fd_for_test(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}
