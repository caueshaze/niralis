use super::*;

#[test]
fn failed_reap_retains_pending_record_and_admission_authority() {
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
            "unreaped".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let child = Arc::new(Mutex::new(
        Command::new("/bin/sleep").arg("30").spawn().unwrap(),
    ));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    let pending = state
        .begin_pending(lease, pid, std::process::id(), session, child.clone())
        .unwrap();
    let poisoned = child.clone();
    let _ = std::thread::spawn(move || {
        let _held = poisoned.lock().unwrap();
        panic!("poison fixture");
    })
    .join();
    assert!(state.abort_pending(pending, false, None).is_err());
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.retained_reservations.len(), 1);
    assert!(state
        .admission
        .reserve(
            "seat0",
            "competitor".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    let mut child = child.lock().unwrap_err().into_inner();
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn missing_pending_preserves_durable_precommit_record() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("admission");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&dir, temp.path().join("lock")).unwrap(),
    ));
    let mut state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        Arc::new(LinuxRecoveryAdminHost),
        None,
        Some(store),
    );
    let lease = state
        .reserve_seat("seat0".into(), "missing-durable".into())
        .unwrap();
    let child = Arc::new(Mutex::new(
        Command::new("/bin/sleep").arg("30").spawn().unwrap(),
    ));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    let pending = state
        .begin_pending(lease, pid, std::process::id(), session, child.clone())
        .unwrap();
    state.pending.clear(); // Simulate the inconsistent missing-record boundary.
    assert!(state.abort_pending(pending, false, None).is_err());
    assert!(dir.join("missing-durable.json").exists());
    assert_eq!(state.retained_reservations.len(), 1);
    assert!(state
        .reserve_seat("seat0".into(), "competitor".into())
        .is_err());
    let mut child = child.lock().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}

fn tracked_cleanup_fixture() -> (
    SupervisorLoopState,
    admission::PendingLifecycleLease,
    Arc<Mutex<Child>>,
) {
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
            "tracked".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let child = Arc::new(Mutex::new(
        Command::new("/bin/sleep").arg("30").spawn().unwrap(),
    ));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    let pending = state
        .begin_pending(lease, pid, std::process::id(), session, child.clone())
        .unwrap();
    (state, pending, child)
}

fn query_tracked(
    state: &mut SupervisorLoopState,
    identity: admission::PendingCleanupIdentity,
    resume: bool,
) -> Option<Result<(), SessionError>> {
    let (result, receiver) = mpsc::channel();
    state.handle_message(WorkerSupervisorMessage::QueryPendingCleanup {
        identity,
        resume,
        result,
    });
    receiver.recv().unwrap()
}

#[test]
fn lost_cleanup_reply_is_queryable_only_for_exact_attempt() {
    let (mut state, pending, _) = tracked_cleanup_fixture();
    let identity = pending.cleanup_identity();
    let other = state
        .admission
        .reserve(
            "seat1",
            "other".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (other, _) = state
        .admission
        .promote(other, RecoveryAdmissionState::Clear)
        .unwrap();
    let other_identity = other.cleanup_identity();
    assert_eq!(query_tracked(&mut state, identity.clone(), false), None);
    let (result, receiver) = mpsc::channel();
    drop(receiver);
    state.handle_message(WorkerSupervisorMessage::AbortPendingTracked {
        lease: pending,
        result,
    });
    assert_eq!(query_tracked(&mut state, other_identity, true), None);
    assert_eq!(
        query_tracked(&mut state, identity.clone(), false),
        Some(Ok(()))
    );
    assert_eq!(query_tracked(&mut state, identity, true), Some(Ok(())));
}

#[test]
fn tracked_cleanup_resumes_retained_authority_without_forgiving_missing_record() {
    let (mut state, pending, _) = tracked_cleanup_fixture();
    let identity = pending.cleanup_identity();
    let entry = state.pending.pop().unwrap();
    let (result, receiver) = mpsc::channel();
    state.handle_message(WorkerSupervisorMessage::AbortPendingTracked {
        lease: pending,
        result,
    });
    assert!(receiver.recv().unwrap().is_err());
    assert!(query_tracked(&mut state, identity.clone(), true)
        .unwrap()
        .is_err());
    assert_eq!(state.retained_reservations.len(), 1);
    state.pending.push(entry);
    assert_eq!(
        query_tracked(&mut state, identity.clone(), true),
        Some(Ok(()))
    );
    assert!(state.retained_reservations.is_empty());
    assert_eq!(query_tracked(&mut state, identity, true), Some(Ok(())));
}

#[test]
fn launcher_recovers_lost_tracked_reply_via_real_supervisor() {
    let (mut state, pending, _) = tracked_cleanup_fixture();
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        while let Ok(message) = receiver.recv() {
            match message {
                WorkerSupervisorMessage::AbortPendingTracked { lease, result } => {
                    drop(result); // Inject a reply lost after the request reached the supervisor.
                    let (result, discarded) = mpsc::channel();
                    drop(discarded);
                    state.handle_message(WorkerSupervisorMessage::AbortPendingTracked {
                        lease,
                        result,
                    });
                }
                WorkerSupervisorMessage::Shutdown => break,
                other => state.handle_message(other),
            }
        }
    });
    let supervisor = WorkerSupervisor {
        sender,
        join: Mutex::new(Some(join)),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    };
    supervisor.tracked_capability_abort(pending);
    assert_eq!(supervisor.unresolved_cleanup.lock().unwrap().len(), 1);
    supervisor.retry_unresolved_cleanup();
    assert!(supervisor.unresolved_cleanup.lock().unwrap().is_empty());
}

#[cfg(test)] #[path = "v129_recovery_capability_reservation_tests.rs"] mod v129_recovery_capability_reservation_tests;
