//! One-shot supervisor bootstrap before discovery. No admission/ledger authority
//! moves here; operational profile transfer and ACK remain independently closed.
use crate::config::ProfileSupervisorConfig;
use niralis_session::profile_supervisor_candidate::{
    AttemptBinding, Candidate, CandidateTransport, UnboundCandidate, TEARDOWN_TIMEOUT,
};
use std::sync::Mutex;
use std::time::Duration;

pub struct ProfileSupervisorCoordinator {
    state: Mutex<State>,
    operational_enabled: bool,
    teardown_timeout: Duration,
    // Only the test harness can project resolution after fixture preflight.
    // No production value can assert the still-missing policy/FD proof.
    #[cfg(test)]
    fixture_resolution: bool,
    #[cfg(test)]
    fixture_arbiter: bool,
    #[cfg(test)]
    fixture_capture: bool,
    #[cfg(test)]
    fixture_transfer: bool,
}
enum State {
    /// Terminal latch: only a daemon restart reopens the profile path.
    Closed,
    Prepared(UnboundCandidate),
    /// Transport between attempts; no attempt context is active.
    Idle(CandidateTransport),
    /// One attempt context is active (Busy).
    Bound(Candidate),
}

/// Terminal outcome of one supervisor attempt, as proven by the handler.
/// Only `Committed` (handoff consumed by the launcher) and
/// `RolledBackReleased` (backend released with disposal proof and the
/// rollback ack completed) may return the transport to Idle; an ack alone
/// is never proof of disposal or consumption.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishOutcome {
    Committed,
    RolledBackReleased,
    Failed,
}
impl ProfileSupervisorCoordinator {
    pub fn disabled() -> Self {
        Self {
            state: Mutex::new(State::Closed),
            operational_enabled: false,
            teardown_timeout: TEARDOWN_TIMEOUT,
            #[cfg(test)]
            fixture_resolution: false,
            #[cfg(test)]
            fixture_arbiter: false,
            #[cfg(test)]
            fixture_capture: false,
            #[cfg(test)]
            fixture_transfer: false,
        }
    }
    pub fn bootstrap(config: Option<&ProfileSupervisorConfig>) -> Self {
        let Some(config) = config else {
            return Self::disabled();
        };
        let (state, operational_enabled) =
            match niralis_session::profile_supervisor_candidate::prestart_confined(
                &config.executable,
                config.uid,
                config.gid,
            ) {
                Ok(candidate) => (State::Prepared(candidate), config.enabled),
                Err(error) => {
                    tracing::warn!(%error, "profile supervisor bootstrap failed; profile remains closed");
                    (State::Closed, false)
                }
            };
        Self {
            state: Mutex::new(state),
            operational_enabled,
            teardown_timeout: TEARDOWN_TIMEOUT,
            #[cfg(test)]
            fixture_resolution: false,
            #[cfg(test)]
            fixture_arbiter: false,
            #[cfg(test)]
            fixture_capture: false,
            #[cfg(test)]
            fixture_transfer: false,
        }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_fixture(candidate: UnboundCandidate) -> Self {
        Self {
            state: Mutex::new(State::Prepared(candidate)),
            operational_enabled: false,
            teardown_timeout: TEARDOWN_TIMEOUT,
            fixture_resolution: true,
            fixture_arbiter: false,
            fixture_capture: false,
            #[cfg(test)]
            fixture_transfer: false,
        }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_fixture_closed(candidate: UnboundCandidate) -> Self {
        Self {
            state: Mutex::new(State::Prepared(candidate)),
            operational_enabled: false,
            teardown_timeout: TEARDOWN_TIMEOUT,
            fixture_resolution: false,
            fixture_arbiter: false,
            fixture_capture: false,
            #[cfg(test)]
            fixture_transfer: false,
        }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_arbiter_fixture(candidate: UnboundCandidate) -> Self {
        Self {
            state: Mutex::new(State::Prepared(candidate)),
            operational_enabled: false,
            teardown_timeout: TEARDOWN_TIMEOUT,
            fixture_resolution: true,
            fixture_arbiter: true,
            fixture_capture: false,
            #[cfg(test)]
            fixture_transfer: false,
        }
    }
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_integrated_arbiter_fixture(candidate: UnboundCandidate) -> Self {
        Self {
            state: Mutex::new(State::Prepared(candidate)),
            operational_enabled: false,
            teardown_timeout: TEARDOWN_TIMEOUT,
            fixture_resolution: true,
            fixture_arbiter: true,
            fixture_capture: true,
            fixture_transfer: false,
        }
    }
    /// Isolated fixture only: also lets the launcher receive the reservation and
    /// capability. The launcher's own transfer gate stays independently closed
    /// unless its fixture opt-in is enabled.
    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(crate) fn from_transfer_arbiter_fixture(candidate: UnboundCandidate) -> Self {
        let mut c = Self::from_integrated_arbiter_fixture(candidate);
        c.fixture_transfer = true;
        c
    }
    pub(crate) fn launch_transfer_enabled(&self) -> bool {
        #[cfg(test)]
        {
            self.fixture_transfer || self.operational_enabled
        }
        #[cfg(not(test))]
        {
            self.operational_enabled
        }
    }
    pub(crate) fn request_launch_handoff(
        &self,
        binding: &AttemptBinding,
        ticket: niralis_discovery::ProfileCaptureTicket,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff>
    {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        Self::bound_candidate(&mut state, binding)?
            .request_launch_handoff(ticket)
            .ok()
    }
    /// Operational capture stays closed outside fixtures until VM validation.
    pub(crate) fn capture_enabled(&self) -> bool {
        #[cfg(test)]
        {
            self.fixture_capture || self.operational_enabled
        }
        #[cfg(not(test))]
        {
            self.operational_enabled
        }
    }
    pub(crate) fn request_capture_intent(
        &self,
        binding: &AttemptBinding,
    ) -> Option<
        niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest,
    > {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        Self::bound_candidate(&mut state, binding)?
            .request_capture_intent()
            .ok()
    }
    pub(crate) fn complete_capture_intent(
        &self,
        binding: &AttemptBinding,
        authorized: bool,
    ) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        match Self::bound_candidate(&mut state, binding) {
            Some(candidate) => candidate.complete_capture_intent(authorized).is_ok(),
            None => false,
        }
    }
}
include!("profile_supervisor_tail.rs");
include!("profile_supervisor_teardown.rs");
