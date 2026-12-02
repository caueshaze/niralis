#[test]
fn supervisor_outcome_classifiers_mark_disconnect_and_timeout_indeterminate() {
    let (_cancel_tx, cancel_rx) = mpsc::channel::<WorkerSupervisorMessage>();
    drop(cancel_rx);
    let dead_supervisor = WorkerSupervisor {
        sender: _cancel_tx,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    };
    assert!(matches!(
        dead_supervisor.reserve_seat_outcome("seat0", "life-1", false),
        SupervisorCallOutcome::Failed(SessionError::WorkerIoFailed)
    ));

    let (timeout_tx, timeout_rx) = mpsc::channel::<WorkerSupervisorMessage>();
    let timeout_supervisor = WorkerSupervisor {
        sender: timeout_tx,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    };
    let reader = std::thread::spawn(move || {
        if let Ok(WorkerSupervisorMessage::ReserveSeat { result, .. }) = timeout_rx.recv() {
            drop(result);
        }
    });
    assert!(matches!(
        timeout_supervisor.reserve_seat_outcome("seat0", "life-1", false),
        SupervisorCallOutcome::Indeterminate
    ));
    reader.join().unwrap();

    let mut registry = supervisor_loop::admission::SeatRegistry::default();
    let lease = registry
        .reserve(
            "seat0",
            "life-1".into(),
            supervisor_loop::admission::RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending_lease, _) = registry
        .promote(
            lease,
            supervisor_loop::admission::RecoveryAdmissionState::Clear,
        )
        .unwrap();
    assert!(matches!(
        dead_supervisor.abort_pending_outcome(pending_lease, false, None),
        (
            RecoveryOutcome::Indeterminate,
            Err(SessionError::WorkerRecoveryIncomplete)
        )
    ));

    let (ok_tx, ok_rx) = mpsc::channel::<WorkerSupervisorMessage>();
    let ack_supervisor = WorkerSupervisor {
        sender: ok_tx,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    };
    let lease2 = {
        let mut reg = supervisor_loop::admission::SeatRegistry::default();
        let l = reg
            .reserve(
                "seat0",
                "life-2".into(),
                supervisor_loop::admission::RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        reg.promote(l, supervisor_loop::admission::RecoveryAdmissionState::Clear)
            .unwrap()
            .0
    };
    let ack_worker = std::thread::spawn(move || {
        if let Ok(WorkerSupervisorMessage::AbortPending { result, .. }) = ok_rx.recv() {
            let _ = result.send(Ok(()));
        }
    });
    assert!(matches!(
        ack_supervisor.abort_pending_outcome(lease2, false, None),
        (RecoveryOutcome::Completed, Ok(()))
    ));
    ack_worker.join().unwrap();
}

#[test]
fn cancel_after_payload_started_blocks_register_and_tracks_recovered_vs_failed() {
    for busy_failure in [false, true] {
        let mode = if busy_failure {
            SupervisorFixtureBoundaryMode::EbusyQuarantine
        } else {
            SupervisorFixtureBoundaryMode::AlreadyEmpty
        };
        let h = setup_flow_harness("payload_started_hold", mode);
        let (pre_commit_tx, pre_commit_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        *h.launcher.test_cancel_hooks.pre_commit.lock().unwrap() = Some(Box::new(move || {
            pre_commit_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        let req = sample_request(4, 40, "seat0");
        let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(4, 40).unwrap());
        let cancel_copy = cancel.clone();

        std::thread::scope(|scope| {
            let listener = &h.listener;
            let actor = scope.spawn(move || {
                let line = read_ctl_line(listener);
                assert!(line.starts_with("started_sent "));
                pre_commit_rx.recv().unwrap();
                assert_eq!(handle.request_cancel(), CancellationRequest::Accepted);
                release_tx.send(()).unwrap();
            });
            let res = h.launcher.begin_login_with_cancel(
                req,
                LoginSecret::new("pw".into()),
                &OkFactory,
                cancel_copy,
            );
            if busy_failure {
                assert_eq!(res, Err(SessionError::WorkerRecoveryIncomplete));
            } else {
                assert_eq!(res, Err(SessionError::LoginCancelled));
            }
            actor.join().unwrap();
        });
        assert_eq!(
            cancel.phase(),
            if busy_failure {
                AttemptCancelPhase::RecoveryFailed
            } else {
                AttemptCancelPhase::RecoveryCompleted
            }
        );
        assert!(h.provider.counters.prepares.load(Ordering::SeqCst) >= 1);
        assert!(h.provider.counters.proofs.load(Ordering::SeqCst) >= 1);
        assert!(h.provider.counters.vt_recoveries.load(Ordering::SeqCst) >= 1);
        let pid: u32 = fs::read_to_string(&h.pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
        let follow_req = sample_request(41, 41, "seat0");
        let (follow_cancel, follow_handle) =
            AttemptCancelState::new(AttemptCancelIdentity::new(41, 41).unwrap());
        if busy_failure {
            assert_eq!(
                h.launcher.begin_login_with_cancel(
                    follow_req,
                    LoginSecret::new("pw".into()),
                    &OkFactory,
                    follow_cancel,
                ),
                Err(SessionError::SessionSeatUnavailable)
            );
        } else {
            assert_eq!(fs::read_dir(&h.records_dir).unwrap().count(), 0);
            assert_eq!(
                follow_handle.request_cancel(),
                CancellationRequest::Accepted
            );
            assert_eq!(
                h.launcher.begin_login_with_cancel(
                    follow_req,
                    LoginSecret::new("pw".into()),
                    &OkFactory,
                    follow_cancel,
                ),
                Err(SessionError::LoginCancelled)
            );
        }
    }
}

#[test]
fn commit_winner_at_l6_rejects_late_cancel_and_preserves_session() {
    let h = setup_flow_harness(
        "complete_normal",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let req = sample_request(5, 50, "seat0");
    let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(5, 50).unwrap());
    let started_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&started_calls);
    let handle_clone = handle.clone();
    std::thread::scope(|scope| {
        let listener = &h.listener;
        let reader = scope.spawn(move || {
            let line = read_ctl_line(listener);
            assert!(line.starts_with("started_sent "));
            calls_ref.fetch_add(1, Ordering::SeqCst);
        });
        let res = h.launcher.begin_login_with_cancel(
            req.clone(),
            LoginSecret::new("pw".into()),
            &OkFactory,
            cancel.clone(),
        );
        assert!(res.is_ok());
        reader.join().unwrap();
    });
    assert_eq!(started_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cancel.phase(), AttemptCancelPhase::Committed);
    assert_eq!(
        handle_clone.request_cancel(),
        CancellationRequest::RejectedCommitted
    );
    let busy_req = sample_request(51, 51, "seat0");
    let (busy_cancel, _) = AttemptCancelState::new(AttemptCancelIdentity::new(51, 51).unwrap());
    assert_eq!(
        h.launcher.begin_login_with_cancel(
            busy_req,
            LoginSecret::new("pw".into()),
            &OkFactory,
            busy_cancel,
        ),
        Err(SessionError::SessionSeatUnavailable)
    );
    h.launcher
        .terminate_session(StartedSession {
            username: "test-user".into(),
            session: req.session,
        })
        .unwrap();
}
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
fn retained_capability_blocks_seat_until_reap_and_supervisor_cleanup() {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::CommandExt;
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
    let (sender, receiver) = UnixDatagram::pair().unwrap();
    let inherited = unsafe { libc::fcntl(receiver.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
    assert!(inherited >= 20);
    let mut command = std::process::Command::new("/bin/sleep");
    command.arg("30");
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(inherited, 6) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = Arc::new(Mutex::new(command.spawn().unwrap()));
    unsafe { libc::close(inherited) };
    drop(receiver);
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
        .send_executable_to_worker(state.identity(), &sender, &[6; 32])
        .unwrap();
    assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
    let (tx, rx) = mpsc::channel::<WorkerSupervisorMessage>();
    let supervisor = Arc::new(WorkerSupervisor {
        sender: tx,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    });
    let reg_for_thread = Arc::clone(&registry);
    let responder = std::thread::spawn(move || {
        if let Ok(WorkerSupervisorMessage::AbortPendingTracked { lease, result }) =
            rx.recv_timeout(Duration::from_secs(5))
        {
            let outcome = reg_for_thread.lock().unwrap().cancel(
                supervisor_loop::admission::AdmissionRollbackLease::Pending(lease),
            );
            result.send(outcome).unwrap();
        } else {
            panic!("missing abort after proof");
        }
    });
    let mut guard = Some(PendingSupervisorGuard {
        supervisor: Arc::clone(&supervisor),
        transaction: Some(login_transaction::pending_capability_fixture(pending)),
        expected_clean: false,
        worker_exit_status: None,
    });
    let mut attempt =
        WorkerAttempt::fixture_sent_capability(Arc::clone(&child), sender, state.identity());
    let held = child.lock().unwrap();
    let (outcome, result) =
        abort_attempt_and_rollback_pending(&mut attempt, &mut guard, &state, true);
    assert_eq!(outcome, crate::RecoveryOutcome::Indeterminate);
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert!(guard.is_none());
    supervisor.retry_retained_capability_cleanup();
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
    drop(held);
    supervisor.retry_retained_capability_cleanup();
    assert!(supervisor
        .retained_capability_cleanup
        .lock()
        .unwrap()
        .is_empty());
    assert!(registry
        .lock()
        .unwrap()
        .reserve(
            "seat0",
            "after-cleanup".into(),
            supervisor_loop::admission::RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .is_ok());
    responder.join().unwrap();
}
