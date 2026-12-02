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
