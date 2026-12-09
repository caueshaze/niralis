impl ProfileSupervisorCoordinator {
    pub(crate) fn request_rollback(
        &self,
        proof: niralis_session::profile_supervisor_candidate::ProfileRollbackDisposalProof,
        ticket: Option<niralis_discovery::ProfileCaptureTicket>,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest>
    {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let request = match &mut *state {
            State::Bound(c) => c.request_rollback(proof, ticket).ok(),
            _ => None,
        };
        if request.is_none() {
            *state = State::Unavailable;
        }
        request
    }
    pub(crate) fn complete_rollback(&self, released: bool) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let done = match &mut *state {
            State::Bound(c) => c.complete_rollback(released).is_ok(),
            _ => false,
        };
        if !done {
            *state = State::Unavailable;
        }
        done
    }
    pub(crate) fn arbiter_enabled(&self) -> bool {
        #[cfg(test)]
        {
            self.fixture_arbiter || self.operational_enabled
        }
        #[cfg(not(test))]
        {
            self.operational_enabled
        }
    }
    pub(crate) fn request_authority(
        &self,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let request = match &mut *state {
            State::Bound(candidate) => candidate.request_authority().ok(),
            _ => None,
        };
        if request.is_none() {
            *state = State::Unavailable;
        }
        request
    }
    pub(crate) fn complete_authority(
        &self,
        outcome: niralis_session::profile_supervisor_candidate::ProfileReservationOutcome,
    ) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let done = match &mut *state {
            State::Bound(candidate) => candidate.complete_authority(outcome).is_ok(),
            _ => false,
        };
        if !done {
            *state = State::Unavailable;
        }
        done
    }
    /// One attempt only. A timeout, death, poisoned lock or duplicate leaves
    /// this coordinator unavailable for the rest of the daemon's lifetime.
    pub(crate) fn bind_once(&self, binding: AttemptBinding) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if let State::Bound(candidate) = &mut *state {
            if candidate.require_alive().is_err() {
                *state = State::Unavailable;
            }
            return false;
        }
        if !matches!(&*state, State::Prepared(_)) {
            return false;
        }
        let prior = std::mem::replace(&mut *state, State::Unavailable);
        let State::Prepared(unbound) = prior else {
            return false;
        };
        let Ok(mut bound) = unbound.bind(binding.clone()) else {
            return false;
        };
        if bound.require_alive().is_err() {
            return false;
        }
        *state = State::Bound(bound);
        // Authentication and identity alone cannot prove intervention, FD
        // transfer, migration or recovery; production must remain closed.
        #[cfg(test)]
        {
            self.fixture_resolution || self.operational_enabled
        }
        #[cfg(not(test))]
        {
            self.operational_enabled
        }
    }
    pub(crate) fn still_alive(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let alive = match &mut *state {
            State::Bound(candidate) => candidate.require_alive().is_ok(),
            _ => false,
        };
        if !alive {
            *state = State::Unavailable;
        }
        alive
    }
}
