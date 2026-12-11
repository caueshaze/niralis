#[test]
fn expected_clean_path_propagates_admission_removal_failure() {
    let temp = tempfile::tempdir().unwrap();
    let admission_dir = temp.path().join("admission");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&admission_dir, temp.path().join("admission.lock")).unwrap(),
    ));
    let mut state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        Arc::new(LinuxRecoveryAdminHost),
        None,
        Some(store),
    );
    let lease = state
        .reserve_seat("seat0".into(), "v129-clean".into())
        .unwrap();
    let child = Arc::new(Mutex::new(Command::new("/bin/true").spawn().unwrap()));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture-user".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    let pending = state
        .begin_pending(lease, pid, std::process::id(), session, child.clone())
        .unwrap();
    let status = child.lock().unwrap().wait().unwrap();
    let path = admission_dir.join("v129-clean.json");
    std::fs::rename(&path, temp.path().join("preserved.json")).unwrap();
    std::fs::write(&path, b"replaced").unwrap();
    assert!(state.abort_pending(pending, true, Some(status)).is_err());
    // The lifecycle label alone may be Free while the admission phase is still
    // PendingLifecycle; actual reservation must remain blocked.
    assert!(state
        .reserve_seat("seat0".into(), "another-attempt".into())
        .is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"replaced");
    assert!(temp.path().join("preserved.json").exists());
}

#[test]
fn missing_pending_entry_keeps_admission_blocked_even_if_reply_is_lost() {
    for drop_reply in [false, true] {
        let mut state = SupervisorLoopState::new(
            SeatRegistry::default(),
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            Arc::new(LinuxRecoveryAdminHost),
            None,
            None,
        );
        let lease = state
            .admission
            .reserve(
                "seat0",
                "missing-pending".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        let (pending, _) = state
            .admission
            .promote(lease, RecoveryAdmissionState::Clear)
            .unwrap();
        let (result, receiver) = std::sync::mpsc::channel();
        if drop_reply {
            drop(receiver);
            state.handle_message(WorkerSupervisorMessage::AbortPending {
                lease: pending,
                expected_clean: false,
                worker_exit_status: None,
                result,
            });
        } else {
            state.handle_message(WorkerSupervisorMessage::AbortPending {
                lease: pending,
                expected_clean: false,
                worker_exit_status: None,
                result,
            });
            assert!(receiver.recv().unwrap().is_err());
        }
        assert_eq!(state.retained_reservations.len(), 1);
        assert!(state
            .admission
            .reserve(
                "seat0",
                "competitor".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .is_err());
    }
}

#[cfg(test)] #[path = "v129_recovery_tracked_cleanup_tests.rs"] mod v129_recovery_tracked_cleanup_tests;
