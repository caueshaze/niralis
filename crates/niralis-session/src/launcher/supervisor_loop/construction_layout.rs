fn acquire_restart_profile_fence(
    store: &Option<Arc<Mutex<PreCommitRuntimeStore>>>,
) -> Result<Option<niralis_discovery::ProfileCaptureFence>, SessionError> {
    let Some(store) = store else {
        return Err(SessionError::PersistentRecoveryUnavailable);
    };
    let store = store
        .lock()
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
    if store.startup_quarantined() || store.has_capability_record() {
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
    let mut store = PreCommitRuntimeStore::open(directory, lock)
        .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
    let _ = store.reconcile_startup(Some(ledger));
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
