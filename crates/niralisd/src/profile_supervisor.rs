//! One-shot supervisor bootstrap before discovery. No admission/ledger authority
//! moves here; operational profile transfer and ACK remain independently closed.
use crate::config::ProfileSupervisorConfig;
use niralis_session::profile_supervisor_candidate::{AttemptBinding, Candidate, UnboundCandidate};
use std::sync::Mutex;

pub struct ProfileSupervisorCoordinator {
    state: Mutex<State>,
    operational_enabled: bool,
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
    Unavailable,
    Prepared(UnboundCandidate),
    Bound(Candidate),
}
impl ProfileSupervisorCoordinator {
    pub fn disabled() -> Self {
        Self {
            state: Mutex::new(State::Unavailable),
            operational_enabled: false,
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
                    (State::Unavailable, false)
                }
            };
        Self {
            state: Mutex::new(state),
            operational_enabled,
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
        ticket: niralis_discovery::ProfileCaptureTicket,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff>
    {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let handoff = match &mut *state {
            State::Bound(c) => c.request_launch_handoff(ticket).ok(),
            _ => None,
        };
        if handoff.is_none() {
            *state = State::Unavailable;
        }
        handoff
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
    ) -> Option<
        niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest,
    > {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let request = match &mut *state {
            State::Bound(c) => c.request_capture_intent().ok(),
            _ => None,
        };
        if request.is_none() {
            *state = State::Unavailable;
        }
        request
    }
    pub(crate) fn complete_capture_intent(&self, authorized: bool) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let done = match &mut *state {
            State::Bound(c) => c.complete_capture_intent(authorized).is_ok(),
            _ => false,
        };
        if !done {
            *state = State::Unavailable;
        }
        done
    }
}
include!("profile_supervisor_tail.rs");
