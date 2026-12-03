//! One-shot supervisor bootstrap before discovery. No admission/ledger authority
//! moves here; operational profile transfer and ACK remain independently closed.
use std::sync::Mutex;
use niralis_session::profile_supervisor_candidate::{AttemptBinding, Candidate, UnboundCandidate};
use crate::config::ProfileSupervisorConfig;

pub struct ProfileSupervisorCoordinator { state: Mutex<State> }
enum State { Unavailable, Prepared(UnboundCandidate), Bound(Candidate) }
impl ProfileSupervisorCoordinator {
    pub fn disabled() -> Self { Self { state: Mutex::new(State::Unavailable) } }
    pub fn bootstrap(config: Option<&ProfileSupervisorConfig>) -> Self {
        let Some(config) = config else { return Self::disabled(); };
        let state = match niralis_session::profile_supervisor_candidate::prestart_confined(&config.executable, config.uid, config.gid) {
            Ok(candidate) => State::Prepared(candidate), Err(_) => State::Unavailable,
        };
        Self { state: Mutex::new(state) }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_fixture(candidate: UnboundCandidate) -> Self { Self { state: Mutex::new(State::Prepared(candidate)) } }
    /// One attempt only. A timeout, death, poisoned lock or duplicate leaves
    /// this coordinator unavailable for the rest of the daemon's lifetime.
    pub(crate) fn bind_once(&self, binding: AttemptBinding) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        if !matches!(&*state, State::Prepared(_)) { return false; }
        let prior = std::mem::replace(&mut *state, State::Unavailable);
        let State::Prepared(unbound) = prior else { return false; };
        let Ok(mut bound) = unbound.bind(binding) else { return false; };
        if bound.require_alive().is_err() { return false; }
        *state = State::Bound(bound);
        true
    }
    pub(crate) fn still_alive(&self) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        let alive = match &mut *state { State::Bound(candidate) => candidate.require_alive().is_ok(), _ => false };
        if !alive { *state = State::Unavailable; }
        alive
    }
}
