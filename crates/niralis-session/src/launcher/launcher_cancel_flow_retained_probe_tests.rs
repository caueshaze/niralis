use super::*;

#[test]
fn p4_begin_pending_error_is_not_cleanup_confirmation() {
    let mut h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let records = h._dir.path().join("p4-records");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&records, h._dir.path().join("p4.lock")).unwrap(),
    ));
    let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(91, 91).unwrap());
    h.launcher.supervisor = Arc::new(supervisor_loop::p4_error_supervisor(
        handle,
        records.clone(),
        store,
    ));
    let result = h.launcher.begin_login_with_cancel(
        sample_request(91, 91, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let remaining = fs::read_dir(&records).unwrap().count();
    println!(
        "P4 result={result:?} phase={:?} remaining_records={remaining}",
        cancel.phase()
    );
    assert_eq!(
        remaining, 1,
        "failed rollback retains the real durable record"
    );
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
}

#[test]
fn retained_probe_capability_keeps_seat_blocked_conservatively() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let registry = Arc::new(Mutex::new(
        supervisor_loop::admission::SeatRegistry::default(),
    ));
    let pending = {
        let mut registry = registry.lock().unwrap();
        let lease = registry
            .reserve(
                "seat0",
                "capability-retained".into(),
                supervisor_loop::admission::RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        registry
            .promote(
                lease,
                supervisor_loop::admission::RecoveryAdmissionState::Clear,
            )
            .unwrap()
            .0
    };
    let child = Arc::new(Mutex::new(
        std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap(),
    ));
    let (sender, receiver) = UnixStream::pair().unwrap();
    let (state, _) =
        crate::AttemptCancelState::new(crate::AttemptCancelIdentity::new(1, 1).unwrap());
    let fd: OwnedFd = tempfile::tempfile().unwrap().into();
    state.begin_operation(1).unwrap();
    state.complete_executable_capture(1, fd, [7; 32]).unwrap();
    state.begin_reservation_with_executable(2).unwrap();
    state.complete_operation(2, true).unwrap();
    state.begin_spawn(3).unwrap();
    state
        .complete_spawn(3, true, Some(Arc::new(|| {})))
        .unwrap();
    state
        .send_executable_to_probe(state.identity(), &sender, &[6; 32])
        .unwrap();
    let _received = crate::capability_transport::receive(&receiver, &[6; 32]).unwrap();
    assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
    let (tx, _rx) = mpsc::channel::<WorkerSupervisorMessage>();
    let supervisor = Arc::new(WorkerSupervisor {
        sender: tx,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    });
    let mut guard = Some(PendingSupervisorGuard {
        supervisor: Arc::clone(&supervisor),
        transaction: Some(login_transaction::pending_capability_fixture(pending)),
        expected_clean: false,
        worker_exit_status: None,
    });
    let mut attempt = WorkerAttempt::fixture_sent_capability(Arc::clone(&child));
    let (outcome, result) =
        abort_attempt_and_rollback_pending(&mut attempt, &mut guard, &mut None, &state, true);
    assert_eq!(outcome, crate::RecoveryOutcome::Indeterminate);
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert!(guard.is_none());
    assert_eq!(
        supervisor.retained_capability_cleanup.lock().unwrap().len(),
        1
    );
    assert!(registry
        .lock()
        .unwrap()
        .reserve(
            "seat0",
            "competing".into(),
            supervisor_loop::admission::RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .is_err());
    assert!(state
        .confirm_recovery(crate::RecoveryOutcome::Completed)
        .is_err());
    supervisor.retained_capability_cleanup.lock().unwrap().clear();
    let _ = child.lock().unwrap().kill();
    let _ = child.lock().unwrap().wait();
}
