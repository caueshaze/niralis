pub(crate) fn run<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, DiscoveryError> {
    run_on(&LIMITER, deadline, work)
}

fn run_on<T: Send + 'static>(
    limiter: &'static Limiter,
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, DiscoveryError> {
    let fail = || DiscoveryError::SessionSelectionChanged;
    let permit = Permit::acquire_on(limiter, deadline)?;
    let fence_generation = permit.fence_generation;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .name("niralis-capture".into())
        .spawn(move || {
            let result = work();
            drop(permit);
            let _ = send.send(result);
        })
        .is_err()
    {
        limiter.mark_timed_out(fence_generation);
        return Err(fail());
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        limiter.mark_timed_out(fence_generation);
        return Err(fail());
    };
    match receive.recv_timeout(remaining) {
        Ok(result) => result,
        Err(_) => {
            limiter.mark_timed_out(fence_generation);
            Err(fail())
        }
    }
}

/// Capture outcomes distinguish a completed refusal from a worker still alive
/// after timeout. A late result is dropped when its receiver is gone.
pub(crate) enum CaptureRunError {
    Rejected(DiscoveryError),
    Indeterminate,
}

pub(crate) fn run_confirmed<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, CaptureRunError> {
    run_confirmed_on(&LIMITER, deadline, work)
}

fn run_confirmed_on<T: Send + 'static>(
    limiter: &'static Limiter,
    deadline: Instant,
    work: impl FnOnce() -> Result<T, DiscoveryError> + Send + 'static,
) -> Result<T, CaptureRunError> {
    let permit = Permit::acquire_on(limiter, deadline).map_err(CaptureRunError::Rejected)?;
    let fence_generation = permit.fence_generation;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .name("niralis-verified-capture".into())
        .spawn(move || {
            let result = work();
            drop(permit);
            let _ = send.send(result);
        })
        .is_err()
    {
        limiter.mark_timed_out(fence_generation);
        return Err(CaptureRunError::Rejected(DiscoveryError::SessionSelectionChanged));
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        limiter.mark_timed_out(fence_generation);
        return Err(CaptureRunError::Indeterminate);
    };
    match receive.recv_timeout(remaining) {
        Ok(result) => result.map_err(CaptureRunError::Rejected),
        Err(_) => {
            limiter.mark_timed_out(fence_generation);
            Err(CaptureRunError::Indeterminate)
        }
    }
}
