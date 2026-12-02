//! Bounded admission shared across all profile captures in this process.
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::DiscoveryError;

static LIMITER: Limiter = Limiter::new(2);
pub(super) const MAX_PROFILES: usize = 32;
pub(super) const TIME_LIMIT: Duration = Duration::from_secs(5);

struct Limiter {
    in_flight: Mutex<usize>,
    available: Condvar,
    limit: usize,
}

impl Limiter {
    const fn new(limit: usize) -> Self {
        Self {
            in_flight: Mutex::new(0),
            available: Condvar::new(),
            limit,
        }
    }

    fn acquire(&self, deadline: Instant) -> Result<Permit<'_>, DiscoveryError> {
        let fail = || DiscoveryError::SessionSelectionChanged;
        let mut count = self.in_flight.lock().map_err(|_| fail())?;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(fail)?;
            if *count < self.limit {
                *count += 1;
                return Ok(Permit { limiter: self });
            }
            let (next, timeout) = self
                .available
                .wait_timeout(count, remaining)
                .map_err(|_| fail())?;
            count = next;
            if timeout.timed_out() {
                return Err(fail());
            }
        }
    }
}

pub(super) struct Permit<'a> {
    limiter: &'a Limiter,
}

impl Permit<'static> {
    pub(super) fn acquire(deadline: Instant) -> Result<Self, DiscoveryError> {
        LIMITER.acquire(deadline)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut count) = self.limiter.in_flight.lock() {
            *count -= 1;
            self.limiter.available.notify_one();
        }
    }
}

/// The permit remains with a stuck worker after the caller times out. Thus at
/// most two blocked kernel I/O calls and their buffers can survive a timeout.
pub(super) fn run<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, DiscoveryError> {
    let fail = || DiscoveryError::SessionSelectionChanged;
    let permit = Permit::acquire(deadline)?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("niralis-capture".into())
        .spawn(move || {
            let _permit = permit;
            let result = work();
            let _ = send.send(result);
        })
        .map_err(|_| fail())?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(fail)?;
    receive.recv_timeout(remaining).map_err(|_| fail())?
}

/// Capture outcomes distinguish a completed refusal from a worker still alive
/// after timeout. A late result is dropped when its receiver is gone.
pub(super) enum CaptureRunError {
    Rejected(DiscoveryError),
    Indeterminate,
}

pub(super) fn run_confirmed<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, CaptureRunError> {
    let permit = Permit::acquire(deadline).map_err(CaptureRunError::Rejected)?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("niralis-verified-capture".into())
        .spawn(move || {
            let _permit = permit;
            let result = work();
            let _ = send.send(result);
        })
        .map_err(|_| CaptureRunError::Rejected(DiscoveryError::SessionSelectionChanged))?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(CaptureRunError::Indeterminate)?;
    receive
        .recv_timeout(remaining)
        .map_err(|_| CaptureRunError::Indeterminate)?
        .map_err(CaptureRunError::Rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_admission_is_bounded_and_timed_out() {
        let limiter = Limiter::new(2);
        let deadline = Instant::now() + Duration::from_secs(1);
        let first = limiter.acquire(deadline).unwrap();
        let second = limiter.acquire(deadline).unwrap();
        assert!(limiter.acquire(Instant::now()).is_err());
        drop(first);
        assert!(limiter.acquire(deadline).is_ok());
        drop(second);
    }

    #[test]
    fn caller_times_out_while_worker_keeps_its_permit() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_millis(100);
        let result = run(deadline, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(())
        });
        assert!(result.is_err());
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(*LIMITER.in_flight.lock().unwrap() >= 1);
        release.send(()).unwrap();
    }
    #[test]
    fn confirmed_capture_timeout_is_indeterminate_until_worker_returns() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_millis(100);
        let result = run_confirmed(deadline, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(CaptureRunError::Indeterminate)));
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
    }
}
