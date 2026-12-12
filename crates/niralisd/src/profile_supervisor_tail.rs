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
        // Authentication and identity alone cannot prove intervention, FD
        // transfer, migration or recovery; production must remain closed.
        // The gate is checked before any hello exchange so a refused bind
        // never installs (or leaks) a Bound context.
        #[cfg(test)]
        let gate_open = self.fixture_resolution || self.operational_enabled;
        #[cfg(not(test))]
        let gate_open = self.operational_enabled;
        if !gate_open {
            // A refused bind is terminal for the owned child: latch Closed
            // and tear the never-bound/idle supervisor down explicitly
            // (bounded) instead of retaining it for the daemon's lifetime.
            // A Bound context is never touched here. The child is extracted
            // under the lock and torn down after releasing it, so the
            // bounded wait never blocks concurrent state access (D1-NB1,
            // partial: bind-internal teardown under the lock remains).
            enum Pending {
                Unbound(UnboundCandidate),
                Transport(CandidateTransport),
            }
            let pending = {
                let Ok(mut state) = self.state.lock() else {
                    return false;
                };
                let prior = std::mem::replace(&mut *state, State::Closed);
                match prior {
                    State::Prepared(unbound) => Some(Pending::Unbound(unbound)),
                    State::Idle(transport) => Some(Pending::Transport(transport)),
                    State::Bound(candidate) => {
                        *state = State::Bound(candidate);
                        None
                    }
                    State::Closed => None,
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
                None => {}
            }
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let prior = std::mem::replace(&mut *state, State::Closed);
        let bound = match prior {
            // bind/bind_attempt tear the child down explicitly (bounded) on
            // failure before returning Err; Closed stays latched here.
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
        true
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
        let State::Bound(mut candidate) = prior else {
            match prior {
                // No attempt was ever bound, so no binding owns this
                // finish: reject it without touching the supervisor,
                // symmetric with Idle below (review B4). Production never
                // calls finish before a successful bind_once; pre-bind
                // failures keep Prepared for the next legitimate attempt.
                // Teardown of Prepared happens only on real pre-bind
                // closing paths (gate-closed bind, failed bind).
                State::Prepared(unbound) => {
                    *state = State::Prepared(unbound);
                }
                // Duplicate/stale finish against an idle transport: no
                // active attempt owns it, so it stays reusable untouched.
                State::Idle(transport) => {
                    *state = State::Idle(transport);
                }
                State::Closed => {}
                State::Bound(_) => unreachable!("Bound handled below"),
            }
            return false;
        };
        if candidate.binding() != binding {
            *state = State::Bound(candidate);
            return false;
        }
        let clean = !candidate.is_dead()
            && candidate.peek_alive()
            && match outcome {
                FinishOutcome::Committed => candidate.handoff_completed(),
                FinishOutcome::RolledBackReleased => {
                    candidate.rollback_completed() && candidate.rollback_released()
                }
                FinishOutcome::Failed => false,
            };
        if !clean {
            // Terminal failure: Closed stays latched regardless of the
            // teardown result; tear the child down explicitly (bounded)
            // instead of relying on Drop. A teardown failure keeps the
            // profile closed until restart, never Idle. Closed is already
            // latched, so release the state lock before the bounded wait
            // (D1-NB1, partial).
            let pid = candidate.pid();
            drop(state);
            let result = candidate.disconnect_and_wait_with_timeout(self.teardown_timeout);
            self.log_teardown_result(Some(pid), result);
            return false;
        }
        // into_transport tears the child down explicitly (bounded) on its
        // failure paths; Closed stays latched on Err either way.
        match candidate.into_transport() {
            Ok(transport) => {
                *state = State::Idle(transport);
                true
            }
            Err(_) => false,
        }
    }
    /// Rollback terminal: Idle only when the backend released the seat with
    /// disposal proof (`released`) and the child ack completed
    /// (`acknowledged`); every other combination latches Closed.
    pub(crate) fn finish_rollback(
        &self,
        binding: &AttemptBinding,
        released: bool,
        acknowledged: bool,
    ) -> bool {
        self.finish_attempt(
            binding,
            if released && acknowledged {
                FinishOutcome::RolledBackReleased
            } else {
                FinishOutcome::Failed
            },
        )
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
