#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_limiter() -> &'static Limiter {
        Box::leak(Box::new(Limiter::new(2)))
    }

    fn isolated_fence(limiter: &'static Limiter) -> ProfileCaptureFence {
        let generation = limiter.try_fence().unwrap();
        ProfileCaptureFence { limiter, generation }
    }

    #[test]
    fn concurrent_admission_is_bounded_and_timed_out() {
        let limiter = isolated_limiter();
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
        let limiter = isolated_limiter();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_millis(100);
        let result = run_on(limiter, deadline, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(())
        });
        assert!(result.is_err());
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(limiter.in_flight.lock().unwrap().active >= 1);
        release.send(()).unwrap();
    }

    #[test]
    fn confirmed_capture_timeout_is_indeterminate_until_worker_returns() {
        let limiter = isolated_limiter();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_millis(100);
        let result = run_confirmed_on(limiter, deadline, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(CaptureRunError::Indeterminate)));
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
    }

    #[test]
    fn fence_blocks_unauthorized_capture_and_reopens_on_drop() {
        let limiter = isolated_limiter();
        let fence = isolated_fence(limiter);
        assert!(fence.is_untainted_pre_capture());
        assert!(limiter.acquire(Instant::now() + Duration::from_millis(30)).is_err());
        assert!(limiter.try_fence().is_err());
        drop(fence);
        assert!(limiter.acquire(Instant::now() + Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn ticket_authorizes_scoped_capture_and_requires_close_for_quiescence() {
        let limiter = isolated_limiter();
        let fence = isolated_fence(limiter);
        let ticket = fence.authorize_attempt_capture().unwrap();
        assert!(!fence.is_untainted_pre_capture());
        assert!(fence.authorize_attempt_capture().is_err());
        assert!(limiter.acquire(Instant::now() + Duration::from_millis(20)).is_err());
        let ok = ticket.run_scoped(|| {
            run_confirmed_on(limiter, Instant::now() + Duration::from_secs(1), || Ok(42))
        });
        assert!(matches!(ok, Ok(42)));
        assert!(!fence.is_quiescent_after_ticket_close());
        fence.close_attempt_capture(ticket).unwrap();
        assert!(fence.is_quiescent_after_ticket_close());
    }

    #[test]
    fn timed_out_ticket_capture_taints_fence_permanently_even_after_late_finish() {
        let limiter = isolated_limiter();
        let fence = isolated_fence(limiter);
        let ticket = fence.authorize_attempt_capture().unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel();
        let res = ticket.run_scoped(|| {
            run_confirmed_on(limiter, Instant::now() + Duration::from_millis(60), move || {
                started.send(()).unwrap();
                let _ = wait.recv();
                Ok(())
            })
        });
        assert!(matches!(res, Err(CaptureRunError::Indeterminate)));
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
        let wait_idle = Instant::now() + Duration::from_secs(1);
        while limiter.in_flight.lock().unwrap().active != 0 && Instant::now() < wait_idle {
            std::thread::yield_now();
        }
        assert_eq!(limiter.in_flight.lock().unwrap().active, 0);
        fence.close_attempt_capture(ticket).unwrap();
        assert!(!fence.is_quiescent_after_ticket_close());
        assert!(!fence.is_quiescent_after_clean_intent());
        assert!(!fence.is_untainted_pre_capture());
    }

    #[test]
    fn fence_refuses_active_work_until_worker_releases_permit() {
        let limiter = isolated_limiter();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, seen) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let _permit = limiter.acquire(Instant::now() + Duration::from_secs(1)).unwrap();
            started.send(()).unwrap();
            wait.recv().unwrap();
        });
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(limiter.try_fence().is_err());
        release.send(()).unwrap();
        worker.join().unwrap();
        drop(isolated_fence(limiter));
    }
}
