impl Drop for ProfileCaptureFence {
    fn drop(&mut self) {
        self.limiter.release_fence(self.generation);
    }
}

impl ProfileCaptureFence {
    pub fn is_untainted_pre_capture(&self) -> bool {
        let Ok(state) = self.limiter.in_flight.lock() else {
            return false;
        };
        state.fenced
            && state.fence_generation == self.generation
            && state.authorized_ticket_generation.is_none()
            && !state.ticket_issued_under_fence
            && state.captures_started_under_fence == 0
            && state.active == 0
            && !state.timed_out_under_fence
    }

    pub fn authorize_attempt_capture(&self) -> Result<ProfileCaptureTicket, DiscoveryError> {
        self.limiter.authorize_ticket(self.generation)?;
        Ok(ProfileCaptureTicket {
            generation: self.generation,
        })
    }

    pub fn close_attempt_capture(
        &self,
        ticket: ProfileCaptureTicket,
    ) -> Result<(), DiscoveryError> {
        self.limiter
            .close_ticket(self.generation, ticket.generation)
    }

    pub fn is_quiescent_after_ticket_close(&self) -> bool {
        let Ok(state) = self.limiter.in_flight.lock() else {
            return false;
        };
        state.fenced
            && state.fence_generation == self.generation
            && state.authorized_ticket_generation.is_none()
            && state.ticket_issued_under_fence
            && state.captures_started_under_fence > 0
            && state.active == 0
            && !state.timed_out_under_fence
    }

    pub fn is_quiescent_after_clean_intent(&self) -> bool {
        let Ok(state) = self.limiter.in_flight.lock() else {
            return false;
        };
        state.fenced
            && state.fence_generation == self.generation
            && state.authorized_ticket_generation.is_none()
            && state.ticket_issued_under_fence
            && state.active == 0
            && !state.timed_out_under_fence
    }
}

/// Linear non-clonable execution ticket binding scoped discovery/capture calls
/// on the caller thread to an active `ProfileCaptureFence` generation.
#[derive(Debug)]
pub struct ProfileCaptureTicket {
    generation: u64,
}

#[path = "profile_budget_impl.rs"]
mod profile_budget_impl;

pub use profile_budget_impl::try_fence_profile_captures;
pub(super) use profile_budget_impl::{CaptureRunError, Permit, run, run_confirmed};
