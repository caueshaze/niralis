use super::*;

#[test]
fn disconnected_supervisor_retains_unsent_cleanup_authority() {
    let (_state, pending, child) = tracked_cleanup_fixture();
    let (sender, receiver) = mpsc::channel();
    drop(receiver);
    let supervisor = WorkerSupervisor {
        sender,
        join: Mutex::new(None),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    };
    supervisor.tracked_capability_abort(pending);
    assert_eq!(
        supervisor.unsent_cleanup_authorities.lock().unwrap().len(),
        1
    );
    assert_eq!(supervisor.unresolved_cleanup.lock().unwrap().len(), 1);
    let mut child = child.lock().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn capability_reservation_requires_durable_store_and_survives_restart_unsent() {
    let mut no_store = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        Arc::new(LinuxRecoveryAdminHost),
        None,
        None,
    );
    assert!(no_store
        .reserve_seat_with_capability("seat0".into(), "no-ledger".into(), true)
        .is_err());
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("admission");
    let lock = temp.path().join("lock");
    {
        let store = Arc::new(Mutex::new(
            PreCommitRuntimeStore::open(&dir, &lock).unwrap(),
        ));
        let ledger = Arc::new(Mutex::new(
            PersistentRecoveryLedger::open(
                temp.path().join("recovery"),
                temp.path().join("recovery.lock"),
            )
            .unwrap(),
        ));
        let mut state = SupervisorLoopState::new(
            SeatRegistry::default(),
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
            Arc::new(LinuxRecoveryAdminHost),
            Some(ledger),
            Some(store),
        );
        let authority = state
            .reserve_seat_with_capability("seat0".into(), "profile-unsent".into(), true)
            .unwrap();
        assert!(dir.join("profile-unsent.json").exists());
        drop(authority); // abrupt process loss: no rollback was delivered
    }
    let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = store.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(store.seat_startup_quarantined("seat0"));
    assert!(dir.join("profile-unsent.json").exists());
    let ledger = Arc::new(Mutex::new(
        PersistentRecoveryLedger::open(
            temp.path().join("recovery"),
            temp.path().join("recovery.lock"),
        )
        .unwrap(),
    ));
    let mut restarted = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        Arc::new(LinuxRecoveryAdminHost),
        Some(ledger),
        Some(Arc::new(Mutex::new(store))),
    );
    assert!(restarted
        .reserve_seat_with_capability("seat0".into(), "competing".into(), true)
        .is_err());
    assert!(restarted
        .reserve_seat("seat0".into(), "traditional-competitor".into())
        .is_err());
}

#[test]
fn capability_scope_cannot_be_confirmed_without_ledger() {
    let (mut state, _lease, child) = tracked_cleanup_fixture();
    state.pending[0].capability_attempt = true;
    let identity = crate::PayloadScopeIdentity {
        unit_name: "niralis-payload-0123456789abcdef0123456789abcdef.scope".into(),
        invocation_id: "0123456789abcdef0123456789abcdef".into(),
        expected_uid: 1000,
        logind_session_id: crate::LogindSessionId::new("c1".into()).unwrap(),
    };
    let pid = child.lock().unwrap().id();
    assert_eq!(state.revalidate_prepared_scope("seat0", "tracked", (pid, std::process::id(), 1), &identity, "nonce"),
        Err(SessionError::PersistentRecoveryUnavailable));
    assert_eq!(
        state.record_prepared_scope(
            "seat0".into(),
            "tracked".into(),
            pid,
            std::process::id(),
            identity,
            "nonce".into()
        ),
        Err(SessionError::PersistentRecoveryUnavailable)
    );
    assert!(matches!(
        state.pending[0].record.state,
        SupervisorRecoveryState::WorkerSpawned { .. }
    ));
    assert!(state
        .admission
        .reserve(
            "seat0",
            "other".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    let mut child = child.lock().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}
