use super::*;

impl Drop for WorkerAttempt {
    fn drop(&mut self) {
        if !self.retained_by_supervisor {
            self.kill_and_reap();
        }
        self.finish();
    }
}

/// Holds an unconfirmed worker/probe transaction retained by the supervisor.
/// Reaping the worker does not prove direct-probe FD disposal, so retained
/// entries remain quarantined until a dedicated probe disposal proof exists.
pub(crate) struct RetainedCapabilityWorker {
    pub(super) _child: Arc<Mutex<Child>>,
}
