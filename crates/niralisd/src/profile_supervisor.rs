//! One-shot supervisor bootstrap before discovery. No admission/ledger authority
//! moves here; operational profile transfer and ACK remain independently closed.
use std::sync::Mutex;
use niralis_session::profile_supervisor_candidate::{AttemptBinding, Candidate, UnboundCandidate};
use crate::config::ProfileSupervisorConfig;

pub struct ProfileSupervisorCoordinator {
    state: Mutex<State>,
    // Only the test harness can project resolution after fixture preflight.
    // No production value can assert the still-missing policy/FD proof.
    #[cfg(test)]
    fixture_resolution: bool,
    #[cfg(test)]
    fixture_arbiter: bool,
    #[cfg(test)]
    fixture_capture: bool,
}
enum State { Unavailable, Prepared(UnboundCandidate), Bound(Candidate) }
impl ProfileSupervisorCoordinator {
    pub fn disabled() -> Self { Self { state: Mutex::new(State::Unavailable), #[cfg(test)] fixture_resolution: false, #[cfg(test)] fixture_arbiter: false, #[cfg(test)] fixture_capture: false } }
    pub fn bootstrap(config: Option<&ProfileSupervisorConfig>) -> Self {
        let Some(config) = config else { return Self::disabled(); };
        let state = match niralis_session::profile_supervisor_candidate::prestart_confined(&config.executable, config.uid, config.gid) {
            Ok(candidate) => State::Prepared(candidate),
            Err(error) => {
                tracing::warn!(%error, "profile supervisor bootstrap failed; profile remains closed");
                State::Unavailable
            },
        };
        Self { state: Mutex::new(state), #[cfg(test)] fixture_resolution: false, #[cfg(test)] fixture_arbiter: false, #[cfg(test)] fixture_capture: false }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_fixture(candidate: UnboundCandidate) -> Self { Self { state: Mutex::new(State::Prepared(candidate)), fixture_resolution: true, fixture_arbiter: false, fixture_capture: false } }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_fixture_closed(candidate: UnboundCandidate) -> Self { Self { state: Mutex::new(State::Prepared(candidate)), fixture_resolution: false, fixture_arbiter: false, fixture_capture: false } }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_arbiter_fixture(candidate: UnboundCandidate) -> Self { Self { state: Mutex::new(State::Prepared(candidate)), fixture_resolution: true, fixture_arbiter: true, fixture_capture: false } }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_integrated_arbiter_fixture(candidate: UnboundCandidate) -> Self { Self { state: Mutex::new(State::Prepared(candidate)), fixture_resolution: true, fixture_arbiter: true, fixture_capture: true } }
    /// Operational capture stays closed outside fixtures until VM validation.
    pub(crate) fn capture_enabled(&self) -> bool {
        #[cfg(test)] { self.fixture_capture }
        #[cfg(not(test))] { false }
    }
    pub(crate) fn request_capture_intent(&self) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest> {
        let Ok(mut state) = self.state.lock() else { return None; };
        let request = match &mut *state { State::Bound(c) => c.request_capture_intent().ok(), _ => None };
        if request.is_none() { *state = State::Unavailable; }
        request
    }
    pub(crate) fn complete_capture_intent(&self, authorized: bool) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        let done = match &mut *state { State::Bound(c) => c.complete_capture_intent(authorized).is_ok(), _ => false };
        if !done { *state = State::Unavailable; }
        done
    }
    pub(crate) fn request_rollback(&self, proof: niralis_session::profile_supervisor_candidate::ProfileRollbackDisposalProof, ticket: Option<niralis_discovery::ProfileCaptureTicket>) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest> {
        let Ok(mut state) = self.state.lock() else { return None; };
        let request = match &mut *state { State::Bound(c) => c.request_rollback(proof, ticket).ok(), _ => None };
        if request.is_none() { *state = State::Unavailable; }
        request
    }
    pub(crate) fn complete_rollback(&self, released: bool) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        let done = match &mut *state { State::Bound(c) => c.complete_rollback(released).is_ok(), _ => false };
        if !done { *state = State::Unavailable; }
        done
    }
    pub(crate) fn arbiter_enabled(&self) -> bool {
        #[cfg(test)] { self.fixture_arbiter }
        #[cfg(not(test))] { false } // deployment and cleanup proofs remain outstanding
    }
    pub(crate) fn request_authority(&self) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest> {
        let Ok(mut state) = self.state.lock() else { return None; };
        let request = match &mut *state { State::Bound(candidate) => candidate.request_authority().ok(), _ => None };
        if request.is_none() { *state = State::Unavailable; }
        request
    }
    pub(crate) fn complete_authority(&self, outcome: niralis_session::profile_supervisor_candidate::ProfileReservationOutcome) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        let done = match &mut *state { State::Bound(candidate) => candidate.complete_authority(outcome).is_ok(), _ => false };
        if !done { *state = State::Unavailable; }
        done
    }
    /// One attempt only. A timeout, death, poisoned lock or duplicate leaves
    /// this coordinator unavailable for the rest of the daemon's lifetime.
    pub(crate) fn bind_once(&self, binding: AttemptBinding) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        if let State::Bound(candidate) = &mut *state {
            if candidate.require_alive().is_err() { *state = State::Unavailable; }
            return false;
        }
        if !matches!(&*state, State::Prepared(_)) { return false; }
        let prior = std::mem::replace(&mut *state, State::Unavailable);
        let State::Prepared(unbound) = prior else { return false; };
        let Ok(mut bound) = unbound.bind(binding.clone()) else { return false; };
        if bound.require_alive().is_err() { return false; }
        *state = State::Bound(bound);
        // Authentication and identity alone cannot prove intervention, FD
        // transfer, migration or recovery; production must remain closed.
        #[cfg(test)]
        { self.fixture_resolution }
        #[cfg(not(test))]
        { false }
    }
    pub(crate) fn still_alive(&self) -> bool {
        let Ok(mut state) = self.state.lock() else { return false; };
        let alive = match &mut *state { State::Bound(candidate) => candidate.require_alive().is_ok(), _ => false };
        if !alive { *state = State::Unavailable; }
        alive
    }
}
