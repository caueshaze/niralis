/// Bounded reap shared by every explicit teardown: SIGKILL, polling
/// try_wait for at most 4s total. Returns true only once the child exit
/// has been observed (reaped). AF_UNIX datagram shutdown does not wake a
/// blocked receiver, so no cooperative EOF grace is awaited: the child is
/// either already exiting (first poll observes it) or it is blocked
/// awaiting a frame and only the signal ends it. Waiting would only
/// delay fail-closed handling behind that blocked recv.
fn reap_bounded(child: &mut Child) -> bool {
    let start = std::time::Instant::now();
    let end = start + Duration::from_secs(4);
    let mut killed = false;
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        if !killed {
            let _ = child.kill();
            killed = true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl UnboundCandidate {
    /// Explicit bounded teardown of a never-bound supervisor child (it may
    /// still be blocked awaiting its first hello frame, where closing the
    /// socket alone never wakes it). Ok only once the exit is reaped; on
    /// timeout the handle is forgotten so Drop cannot block unboundedly on
    /// wait, and Err is returned for the caller to stay fail-closed.
    pub fn disconnect_and_wait(mut self) -> io::Result<()> {
        let Some(mut child) = self.child.take() else { return Ok(()); };
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        if reap_bounded(&mut child) {
            Ok(())
        } else {
            std::mem::forget(child);
            Err(denied())
        }
    }
}

impl CandidateTransport {
    /// Explicit bounded teardown of the persistent transport. Ok only once
    /// the child exit is reaped; on timeout the handle is forgotten so Drop
    /// cannot block unboundedly on wait, and Err is returned.
    pub fn disconnect_and_wait(mut self) -> io::Result<()> {
        let shutdown = self.socket.shutdown(std::net::Shutdown::Both);
        if reap_bounded(&mut self.child) {
            shutdown?;
            Ok(())
        } else {
            // CandidateTransport: Drop would block unboundedly on wait;
            // forget the whole transport (handle included) instead.
            std::mem::forget(self);
            Err(denied())
        }
    }
}
