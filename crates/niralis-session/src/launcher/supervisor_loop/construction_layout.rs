fn acquire_restart_profile_fence(
    store: &Option<Arc<Mutex<PreCommitRuntimeStore>>>,
) -> Result<Option<niralis_discovery::ProfileCaptureFence>, SessionError> {
    let Some(store) = store else {
        return Err(SessionError::PersistentRecoveryUnavailable);
    };
    let store = store
        .lock()
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
    if store.startup_capture_state()? == niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked {
        niralis_discovery::try_fence_profile_captures()
            .map(Some)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)
    } else {
        Ok(None)
    }
}

fn open_precommit_store(
    ledger: &PersistentRecoveryLedger,
) -> Result<Arc<Mutex<PreCommitRuntimeStore>>, SessionError> {
    open_precommit_store_at(
        ledger,
        std::path::Path::new(DEFAULT_PRECOMMIT_RUNTIME_DIR),
        std::path::Path::new(DEFAULT_PRECOMMIT_RUNTIME_LOCK),
    )
}

fn open_precommit_store_at(
    ledger: &PersistentRecoveryLedger,
    directory: &std::path::Path,
    lock: &std::path::Path,
) -> Result<Arc<Mutex<PreCommitRuntimeStore>>, SessionError> {
    if ledger.startup_quarantined() { return Err(SessionError::PersistentRecoveryUnavailable); }
    let mut store = PreCommitRuntimeStore::open(directory, lock)
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
    let _ = store.reconcile_startup(Some(ledger));
    store.startup_capture_state()?;
    Ok(Arc::new(Mutex::new(store)))
}

#[cfg(any(
    test,
    feature = "integration-test-control",
    feature = "supervisor-test-fixtures"
))]
fn open_fixture_precommit_store(
    ledger: &PersistentRecoveryLedger,
) -> Arc<Mutex<PreCommitRuntimeStore>> {
    let parent = ledger.directory.parent().expect("fixture ledger parent");
    let mut store =
        PreCommitRuntimeStore::open(parent.join("admission"), parent.join("admission.lock"))
            .expect("isolated fixture precommit store must be available");
    let _ = store.reconcile_startup(Some(ledger));
    Arc::new(Mutex::new(store))
}

#[cfg(test)] #[path = "construction_fixture_precommit_open_tests.rs"] mod construction_fixture_precommit_open_tests;

#[cfg(test)]
#[path = "d2_startup_tests.rs"]
mod d2_startup_tests;

#[cfg(test)]
#[test]
fn d2_corrupt_records_cannot_produce_a_recoverable_fence() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("records");
    let lock = root.path().join("lock");
    drop(PreCommitRuntimeStore::open(&directory, &lock).unwrap());
    std::fs::write(directory.join("bad.json"), b"invalid").unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    store.reconcile_startup(None);
    assert!(acquire_restart_profile_fence(&Some(Arc::new(Mutex::new(store)))).is_err());
}
