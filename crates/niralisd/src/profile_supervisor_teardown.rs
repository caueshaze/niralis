impl ProfileSupervisorCoordinator {
    /// Record a teardown that did not confirm the reap. `Closed` is already
    /// latched by the caller before teardown starts, so a timeout changes
    /// nothing about reachability; it only means the session crate's
    /// deferred reaper now owns collecting the child. Never discard this
    /// result silently (review B2).
    fn log_teardown_result(&self, pid: Option<u32>, result: std::io::Result<()>) {
        if let Err(error) = result {
            tracing::warn!(
                pid = ?pid,
                %error,
                timeout_secs = self.teardown_timeout.as_secs_f64(),
                "profile supervisor teardown timed out; Closed latched, deferred reaper owns child collection"
            );
        }
    }

    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn set_teardown_timeout_for_test(&mut self, timeout: Duration) {
        self.teardown_timeout = timeout;
    }

    /// Explicit bounded teardown before the coordinator is discarded
    /// (e.g. the seal-failure fallback in main discards the bootstrap
    /// instance). Latches Closed, releases the state lock, then tears the
    /// owned child down outside the lock; a timeout is logged and the
    /// deferred reaper owns collection. Idempotent: a Closed coordinator
    /// has nothing to tear down.
    pub fn shutdown(&self) {
        enum Pending {
            Unbound(UnboundCandidate),
            Transport(CandidateTransport),
            Candidate(Candidate),
        }
        let pending = {
            let Ok(mut state) = self.state.lock() else { return };
            let prior = std::mem::replace(&mut *state, State::Closed);
            match prior {
                State::Closed => None,
                State::Prepared(unbound) => Some(Pending::Unbound(unbound)),
                State::Idle(transport) => Some(Pending::Transport(transport)),
                State::Bound(candidate) => Some(Pending::Candidate(candidate)),
            }
        };
        match pending {
            Some(Pending::Unbound(unbound)) => {
                let pid = unbound.pid().ok();
                let result = unbound.disconnect_and_wait_with_timeout(self.teardown_timeout);
                self.log_teardown_result(pid, result);
            }
            Some(Pending::Transport(transport)) => {
                let pid = transport.pid();
                let result = transport.disconnect_and_wait_with_timeout(self.teardown_timeout);
                self.log_teardown_result(Some(pid), result);
            }
            Some(Pending::Candidate(candidate)) => {
                let pid = candidate.pid();
                let result = candidate.disconnect_and_wait_with_timeout(self.teardown_timeout);
                self.log_teardown_result(Some(pid), result);
            }
            None => {}
        }
    }
}
