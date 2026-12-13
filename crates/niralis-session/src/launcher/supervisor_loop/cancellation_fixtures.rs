use super::*;

#[cfg(test)]
pub(in crate::launcher) fn p4_error_supervisor(
    cancel: crate::AttemptCancelHandle,
    records: std::path::PathBuf,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
) -> WorkerSupervisor {
    use std::os::unix::fs::PermissionsExt;
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut state = SupervisorLoopState::new(
            SeatRegistry::default(),
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            Arc::new(LinuxRecoveryAdminHost),
            None,
            Some(store),
        );
        while let Ok(message) = receiver.recv() {
            if matches!(message, WorkerSupervisorMessage::Shutdown) {
                break;
            }
            if matches!(message, WorkerSupervisorMessage::BeginPending { .. }) {
                assert_eq!(
                    cancel.request_cancel(),
                    crate::CancellationRequest::Accepted
                );
                // Actual rejection path: discovery authority changes while admission is in flight.
                state.admission.block_for_logind_owner_change();
                // Actual rollback I/O failure, only within the temporary fixture directory.
                fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
            }
            state.handle_message(message);
        }
        fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
    });
    WorkerSupervisor {
        sender,
        join: Mutex::new(Some(join)),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(in crate::launcher) enum PendingFixtureOutcome {
    RefuseRollbackCompleted,
    RefuseRollbackFailed,
    NoResponse,
}

/// E2 fixture: intercepts `BeginPending` before the real supervisor handling.
///
/// Refusal variants block discovery (real promotion refusal in `begin_pending`)
/// and then delegate to the unchanged `handle_message`, so the rollback outcome
/// is produced by the real admission/store code, never by a constant. The
/// `Failed` variant reproduces the isolated directory-permission failure of
/// `p4_error_supervisor` inside the fixture temporary directory only.
/// `NoResponse` preserves the real processing and possession (the message is
/// handled with a sink reply channel) and closes only the caller reply channel
/// without sending, so the launcher observes a disconnect, not a refusal.
/// Receipt is recorded in `events` before any reply can be observed, and the
/// worker-started marker is awaited so reaping is observable afterwards
/// without the test performing the first collection itself.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(in crate::launcher) fn p5_pending_supervisor(
    cancel: Option<crate::AttemptCancelHandle>,
    records: std::path::PathBuf,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
    worker_started_marker: std::path::PathBuf,
    events: Arc<Mutex<Vec<String>>>,
    outcome: PendingFixtureOutcome,
) -> WorkerSupervisor {
    use std::os::unix::fs::PermissionsExt;
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut state = SupervisorLoopState::new(
            SeatRegistry::default(),
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            Arc::new(LinuxRecoveryAdminHost),
            None,
            Some(store),
        );
        while let Ok(message) = receiver.recv() {
            if matches!(message, WorkerSupervisorMessage::Shutdown) {
                break;
            }
            let WorkerSupervisorMessage::BeginPending {
                lease,
                worker_pid,
                launcher_pid,
                session,
                child,
                result,
            } = message
            else {
                state.handle_message(message);
                continue;
            };
            events.lock().unwrap().push("begin_pending_received".into());
            for _ in 0..5000 {
                if worker_started_marker.exists() {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(1));
            }
            assert!(worker_started_marker.exists(), "worker started marker");
            events.lock().unwrap().push("worker_started".into());
            if let Some(handle) = &cancel {
                assert_eq!(
                    handle.request_cancel(),
                    crate::CancellationRequest::Accepted
                );
                events.lock().unwrap().push("cancel_requested".into());
            }
            match outcome {
                PendingFixtureOutcome::NoResponse => {
                    let (sink_tx, sink_rx) = mpsc::channel();
                    state.handle_message(WorkerSupervisorMessage::BeginPending {
                        lease,
                        worker_pid,
                        launcher_pid,
                        session,
                        child,
                        result: sink_tx,
                    });
                    events
                        .lock()
                        .unwrap()
                        .push("begin_pending_processed_without_reply".into());
                    drop(result);
                    drop(sink_rx);
                }
                PendingFixtureOutcome::RefuseRollbackCompleted
                | PendingFixtureOutcome::RefuseRollbackFailed => {
                    state.admission.block_for_logind_owner_change();
                    events.lock().unwrap().push("discovery_blocked".into());
                    if matches!(outcome, PendingFixtureOutcome::RefuseRollbackFailed) {
                        fs::set_permissions(&records, fs::Permissions::from_mode(0o500))
                            .unwrap();
                        events.lock().unwrap().push("records_readonly".into());
                    }
                    state.handle_message(WorkerSupervisorMessage::BeginPending {
                        lease,
                        worker_pid,
                        launcher_pid,
                        session,
                        child,
                        result,
                    });
                }
            }
        }
        let _ = fs::set_permissions(&records, fs::Permissions::from_mode(0o700));
    });
    WorkerSupervisor {
        sender,
        join: Mutex::new(Some(join)),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    }
}

pub(in crate::launcher) fn p4_cancel_reserve_supervisor(
    cancel: crate::AttemptCancelHandle,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
) -> WorkerSupervisor {
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut state = SupervisorLoopState::new(
            SeatRegistry::default(),
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            Arc::new(LinuxRecoveryAdminHost),
            None,
            Some(store),
        );
        while let Ok(message) = receiver.recv() {
            if matches!(message, WorkerSupervisorMessage::Shutdown) {
                break;
            }
            if matches!(message, WorkerSupervisorMessage::ReserveSeat { .. }) {
                assert_eq!(
                    cancel.request_cancel(),
                    crate::CancellationRequest::Accepted
                );
            }
            state.handle_message(message);
        }
    });
    WorkerSupervisor {
        sender,
        join: Mutex::new(Some(join)),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    }
}
