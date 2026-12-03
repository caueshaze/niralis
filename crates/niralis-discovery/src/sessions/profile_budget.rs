//! Bounded admission shared across all profile captures in this process.
use std::cell::Cell;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::DiscoveryError;

static LIMITER: Limiter = Limiter::new(2);
pub(super) const MAX_PROFILES: usize = 32;
pub(super) const TIME_LIMIT: Duration = Duration::from_secs(5);

std::thread_local! {
    static ACTIVE_TICKET_GENERATION: Cell<Option<u64>> = const { Cell::new(None) };
}

#[derive(Default)]
struct LimiterState {
    active: usize,
    fenced: bool,
    fence_generation: u64,
    authorized_ticket_generation: Option<u64>,
    ticket_issued_under_fence: bool,
    captures_started_under_fence: usize,
    timed_out_under_fence: bool,
}

struct Limiter {
    in_flight: Mutex<LimiterState>,
    available: Condvar,
    limit: usize,
}

impl Limiter {
    const fn new(limit: usize) -> Self {
        Self {
            in_flight: Mutex::new(LimiterState {
                active: 0,
                fenced: false,
                fence_generation: 0,
                authorized_ticket_generation: None,
                ticket_issued_under_fence: false,
                captures_started_under_fence: 0,
                timed_out_under_fence: false,
            }),
            available: Condvar::new(),
            limit,
        }
    }

    fn try_fence(&self) -> Result<u64, DiscoveryError> {
        let mut state = self.in_flight.lock().map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if state.fenced || state.active != 0 {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let next = state
            .fence_generation
            .checked_add(1)
            .ok_or(DiscoveryError::SessionSelectionChanged)?;
        state.fenced = true;
        state.fence_generation = next;
        state.authorized_ticket_generation = None;
        state.ticket_issued_under_fence = false;
        state.captures_started_under_fence = 0;
        state.timed_out_under_fence = false;
        Ok(next)
    }

    fn release_fence(&self, generation: u64) {
        if let Ok(mut state) = self.in_flight.lock() {
            if state.fenced && state.fence_generation == generation {
                state.fenced = false;
                state.authorized_ticket_generation = None;
                state.ticket_issued_under_fence = false;
                state.captures_started_under_fence = 0;
                state.timed_out_under_fence = false;
                self.available.notify_all();
            }
        }
    }

    fn authorize_ticket(&self, generation: u64) -> Result<(), DiscoveryError> {
        let mut state = self.in_flight.lock().map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !state.fenced
            || state.fence_generation != generation
            || state.ticket_issued_under_fence
            || state.authorized_ticket_generation.is_some()
            || state.captures_started_under_fence != 0
            || state.timed_out_under_fence
            || state.active != 0
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        state.authorized_ticket_generation = Some(generation);
        state.ticket_issued_under_fence = true;
        Ok(())
    }

    fn close_ticket(&self, fence_generation: u64, ticket_generation: u64) -> Result<(), DiscoveryError> {
        if fence_generation != ticket_generation {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let mut state = self.in_flight.lock().map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !state.fenced
            || state.fence_generation != fence_generation
            || state.authorized_ticket_generation != Some(ticket_generation)
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        state.authorized_ticket_generation = None;
        self.available.notify_all();
        Ok(())
    }

    fn mark_timed_out(&self, fence_generation: Option<u64>) {
        let Some(generation) = fence_generation else {
            return;
        };
        if let Ok(mut state) = self.in_flight.lock() {
            if state.fenced && state.fence_generation == generation {
                state.timed_out_under_fence = true;
            }
        }
    }

    fn acquire(&'static self, deadline: Instant) -> Result<Permit, DiscoveryError> {
        let fail = || DiscoveryError::SessionSelectionChanged;
        let current_ticket = ACTIVE_TICKET_GENERATION.with(Cell::get);
        let mut count = self.in_flight.lock().map_err(|_| fail())?;
        loop {
            if !count.fenced && count.active < self.limit {
                count.active += 1;
                return Ok(Permit { limiter: self, fence_generation: None });
            }
            let ticket_allowed = count.fenced
                && !count.timed_out_under_fence
                && current_ticket == Some(count.fence_generation)
                && count.authorized_ticket_generation == Some(count.fence_generation)
                && count.active < self.limit;
            if ticket_allowed {
                let generation = count.fence_generation;
                count.active += 1;
                count.captures_started_under_fence += 1;
                return Ok(Permit {
                    limiter: self,
                    fence_generation: Some(generation),
                });
            }
            let remaining = deadline.checked_duration_since(Instant::now()).ok_or_else(fail)?;
            let (next, timeout) = self.available.wait_timeout(count, remaining).map_err(|_| fail())?;
            count = next;
            if timeout.timed_out() {
                return Err(fail());
            }
        }
    }
}

/// Exclusive process-local fence over registration, selection, reload and
/// verified recapture. It cannot be cloned; dropping it permits new captures.
pub struct ProfileCaptureFence {
    limiter: &'static Limiter,
    generation: u64,
}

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

    pub fn close_attempt_capture(&self, ticket: ProfileCaptureTicket) -> Result<(), DiscoveryError> {
        self.limiter.close_ticket(self.generation, ticket.generation)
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

impl ProfileCaptureTicket {
    pub fn run_scoped<T>(&self, work: impl FnOnce() -> T) -> T {
        struct ResetGuard(Option<u64>);
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                ACTIVE_TICKET_GENERATION.with(|slot| slot.set(self.0));
            }
        }
        let previous = ACTIVE_TICKET_GENERATION.with(|slot| slot.replace(Some(self.generation)));
        let _reset = ResetGuard(previous);
        work()
    }
}

/// Refuse rather than waiting if any capture (including timed-out work) is
/// active, or a prior owner holds the fence. No capture can start until drop.
pub fn try_fence_profile_captures() -> Result<ProfileCaptureFence, DiscoveryError> {
    let generation = LIMITER.try_fence()?;
    Ok(ProfileCaptureFence {
        limiter: &LIMITER,
        generation,
    })
}

pub(super) struct Permit {
    limiter: &'static Limiter,
    fence_generation: Option<u64>,
}

impl Permit {
    fn acquire_on(limiter: &'static Limiter, deadline: Instant) -> Result<Self, DiscoveryError> {
        limiter.acquire(deadline)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut count) = self.limiter.in_flight.lock() {
            count.active -= 1;
            self.limiter.available.notify_all();
        }
    }
}

include!("profile_budget_runner.rs");

#[cfg(test)]
include!("profile_budget_tests.rs");
