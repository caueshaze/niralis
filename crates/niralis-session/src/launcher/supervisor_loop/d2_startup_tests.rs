use super::*;
use niralis_discovery::ProfileCaptureStartupState;

#[test]
fn d2_retained_precommit_has_typed_fence_without_mutating_bytes() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("admission");
    let lock = root.path().join("admission.lock");
    {
        let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
        store.create_reserved_with_capability("retained", 1, "seat0", 2, true).unwrap();
    }
    let before = std::fs::read(directory.join("retained.json")).unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    store.reconcile_startup(None);
    assert_eq!(store.startup_capture_state().unwrap(), ProfileCaptureStartupState::RecoveryCaptureBlocked);
    let store = Some(Arc::new(Mutex::new(store)));
    let fence = acquire_restart_profile_fence(&store).unwrap().unwrap();
    assert_eq!(std::fs::read(directory.join("retained.json")).unwrap(), before);
    drop(fence);
    drop(store);
    let ledger = PersistentRecoveryLedger::open(root.path().join("recovery"), root.path().join("recovery.lock")).unwrap();
    let supervisor = WorkerSupervisor::new_with_persistent_ledger_fixture(Arc::new(LinuxSupervisorRecoveryProvider), ledger, true);
    assert_eq!(supervisor.startup_capture_state().unwrap(), ProfileCaptureStartupState::RecoveryCaptureBlocked);
    assert_eq!(supervisor.seat_generation("seat0"), None);
    assert_eq!(std::fs::read(directory.join("retained.json")).unwrap(), before);
}

#[test]
fn d2_invalid_precommit_is_not_recoverable_retention() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("records");
    let lock = root.path().join("lock");
    drop(PreCommitRuntimeStore::open(&directory, &lock).unwrap());
    std::fs::write(directory.join("bad.json"), b"invalid").unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    store.reconcile_startup(None);
    assert!(matches!(store.startup_capture_state(), Err(SessionError::PersistentRecoveryInvalid)));
    assert!(matches!(acquire_restart_profile_fence(&Some(Arc::new(Mutex::new(store)))), Err(SessionError::PersistentRecoveryInvalid)));
    assert_eq!(std::fs::read(directory.join("bad.json")).unwrap(), b"invalid");
}

#[test]
fn d2_missing_or_poisoned_authority_is_infrastructure_failure() {
    assert!(matches!(acquire_restart_profile_fence(&None), Err(SessionError::PersistentRecoveryUnavailable)));
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(PreCommitRuntimeStore::open(root.path().join("r"), root.path().join("l")).unwrap()));
    let child_store = store.clone();
    let _ = std::thread::spawn(move || { let _guard = child_store.lock().unwrap(); panic!("poison fixture"); }).join();
    assert!(matches!(acquire_restart_profile_fence(&Some(store)), Err(SessionError::PersistentRecoveryUnavailable)));
}

#[test]
fn d2_multiple_retained_boots_are_observed_without_election_or_mutation() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("admission");
    let lock = root.path().join("admission.lock");
    {
        let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
        for id in ["same", "previous"] { store.create_reserved_with_capability(id, 1, "seat0", 99, true).unwrap(); }
    }
    let previous = dir.join("previous.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&previous).unwrap()).unwrap();
    record["boot_id"] = serde_json::json!("previous-boot-fixture");
    std::fs::write(&previous, serde_json::to_vec(&record).unwrap()).unwrap();
    let before: Vec<_> = ["same", "previous"].iter().map(|id| std::fs::read(dir.join(format!("{id}.json"))).unwrap()).collect();
    let ledger = PersistentRecoveryLedger::open(root.path().join("recovery"), root.path().join("recovery.lock")).unwrap();
    let supervisor = WorkerSupervisor::new_with_persistent_ledger_fixture(Arc::new(LinuxSupervisorRecoveryProvider), ledger, true);
    assert_eq!(supervisor.seat_generation("seat0"), None);
    for _ in 0..3 {
        let snapshot = supervisor.observe_seat("seat0");
        assert!(snapshot.identity().is_some());
        assert_eq!(snapshot.availability(), niralis_protocol::SeatAvailability::RecoveryBlocked);
    }
    assert_eq!(supervisor.seat_generation("seat0"), None);
    let after: Vec<_> = ["same", "previous"].iter().map(|id| std::fs::read(dir.join(format!("{id}.json"))).unwrap()).collect();
    assert_eq!(before, after);
}
