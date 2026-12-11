impl ProfileSupervisorCoordinator {
    fn bound_candidate<'a>(
        state: &'a mut State,
        binding: &AttemptBinding,
    ) -> Option<&'a mut Candidate> {
        match state {
            State::Bound(candidate)
                if candidate.binding() == binding && !candidate.is_dead() =>
            {
                Some(candidate)
            }
            _ => None,
        }
    }
    pub(crate) fn request_rollback(
        &self,
        binding: &AttemptBinding,
        proof: niralis_session::profile_supervisor_candidate::ProfileRollbackDisposalProof,
        ticket: Option<niralis_discovery::ProfileCaptureTicket>,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest>
    {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        Self::bound_candidate(&mut state, binding)?.request_rollback(proof, ticket).ok()
    }
    pub(crate) fn complete_rollback(&self, binding: &AttemptBinding, released: bool) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        match Self::bound_candidate(&mut state, binding) {
            Some(candidate) => candidate.complete_rollback(released).is_ok(),
            None => false,
        }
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
        binding: &AttemptBinding,
    ) -> Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        Self::bound_candidate(&mut state, binding)?.request_authority().ok()
    }
    pub(crate) fn complete_authority(
        &self,
        binding: &AttemptBinding,
        outcome: niralis_session::profile_supervisor_candidate::ProfileReservationOutcome,
    ) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        match Self::bound_candidate(&mut state, binding) {
            Some(candidate) => candidate.complete_authority(outcome).is_ok(),
            None => false,
        }
    }
    /// Bind a fresh attempt context over the prepared candidate (first
    /// attempt) or the idle persistent transport (later attempts). While an
    /// attempt is Busy, a concurrent bind is rejected without touching the
    /// active context. Any failure to bind closes the profile path.
    pub(crate) fn bind_once(&self, binding: AttemptBinding) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let prior = std::mem::replace(&mut *state, State::Closed);
        let bound = match prior {
            State::Prepared(unbound) => match unbound.bind(binding) {
                Ok(candidate) => candidate,
                Err(_) => return false,
            },
            State::Idle(transport) => match transport.bind_attempt(binding) {
                Ok(candidate) => candidate,
                Err(_) => return false,
            },
            State::Bound(candidate) => {
                *state = State::Bound(candidate);
                return false;
            }
            State::Closed => return false,
        };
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
    /// Close out the active attempt. A clean terminal outcome (matching
    /// binding, live context, completed handoff/rollback exchange, no
    /// residual transport message) returns the transport to Idle for the
    /// next attempt; anything else latches Closed until daemon restart.
    /// A finish for a stale, duplicated or foreign binding is rejected
    /// without touching the active attempt.
    pub(crate) fn finish_attempt(&self, binding: &AttemptBinding, outcome: FinishOutcome) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let prior = std::mem::replace(&mut *state, State::Closed);
        let State::Bound(candidate) = prior else {
            *state = prior;
            return false;
        };
        if candidate.binding() != binding {
            *state = State::Bound(candidate);
            return false;
        }
        let clean = !candidate.is_dead()
            && match outcome {
                FinishOutcome::Committed => candidate.handoff_completed(),
                FinishOutcome::RolledBackReleased => {
                    candidate.rollback_completed() && candidate.rollback_released()
                }
                FinishOutcome::Failed => false,
            };
        if !clean {
            return false;
        }
        match candidate.into_transport() {
            Ok(transport) => {
                *state = State::Idle(transport);
                true
            }
            Err(_) => false,
        }
    }
    /// Liveness peek only: never consumes or modifies an attempt context.
    pub(crate) fn still_alive(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        match &mut *state {
            State::Bound(candidate) => candidate.peek_alive(),
            State::Idle(transport) => transport.peek_alive(),
            _ => false,
        }
    }
}
