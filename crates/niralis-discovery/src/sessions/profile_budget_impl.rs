use super::*;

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

pub(crate) struct Permit {
    pub(super) limiter: &'static Limiter,
    pub(super) fence_generation: Option<u64>,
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
