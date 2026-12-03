use super::*;
use crate::launcher::seat_discovery::stable_logind_seat_snapshot;
use tracing::warn;

impl SupervisorLoopState {
    pub(super) fn new(
        admission: SeatRegistry,
        recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
        recovery_admin_host: RecoveryAdminHostRef,
        ledger: Option<Arc<Mutex<PersistentRecoveryLedger>>>,
        precommit_store: Option<Arc<Mutex<PreCommitRuntimeStore>>>,
    ) -> Self {
        Self {
            children: Vec::new(),
            pending: Vec::new(),
            retained_reservations: Vec::new(),
            cleanup_results: Default::default(),
            reservation_transfers: Vec::new(),
            profile_requests: Default::default(),
            profile_capture_fences: Default::default(),
            pending_transfers: Vec::new(),
            quarantined: Vec::new(),
            admission,
            recovery_provider,
            recovery_admin_host,
            ledger,
            precommit_store,
            last_seat_rescan: Instant::now(),
        }
    }
}

impl WorkerSupervisor {
    /// Non-persistent launcher used only by tests and local mock wiring.  The
    /// installed daemon uses `new_with_persistent_ledger`, which performs the
    /// authoritative logind startup snapshot.
    pub(in crate::launcher) fn new() -> Self {
        let (sender, receiver) = mpsc::channel();
        let join = thread::spawn(move || {
            SupervisorLoopState::new(
                SeatRegistry::default(),
                Arc::new(LinuxSupervisorRecoveryProvider),
                Arc::new(LinuxRecoveryAdminHost),
                None,
                None,
            )
            .run(receiver)
        });
        Self {
            sender,
            join: Mutex::new(Some(join)),
            retained_capability_cleanup: Mutex::new(Vec::new()),
            unresolved_cleanup: Mutex::new(Vec::new()),
            unsent_cleanup_authorities: Mutex::new(Vec::new()),
        }
    }

    pub(in crate::launcher) fn new_with_persistent_ledger(
        recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
        mut ledger: PersistentRecoveryLedger,
    ) -> Result<Self, SessionError> {
        let precommit_store = Some(open_precommit_store(&ledger)?);
        // A previous capability record makes its exposure unknown. Close the
        // discovery fence before returning the backend and before catalog load.
        let startup_fence = acquire_restart_profile_fence(&precommit_store)?;
        StartupRecoveryCoordinator::new(recovery_provider.as_ref()).reconcile(&mut ledger);
        let snapshot = stable_logind_seat_snapshot().map_err(|error| {
            warn!(
                ?error,
                "authoritative logind seat snapshot rejected during startup"
            );
            SessionError::LogindSeatSnapshotUnavailable
        })?;
        let admission = SeatRegistry::from_logind_snapshot(snapshot);
        let (sender, receiver) = mpsc::channel();
        let ledger = Arc::new(Mutex::new(ledger));
        let join = thread::spawn(move || {
            let mut state = SupervisorLoopState::new(
                admission,
                recovery_provider,
                Arc::new(LinuxRecoveryAdminHost),
                Some(ledger),
                precommit_store,
            );
            if let Some(fence) = startup_fence { state.profile_capture_fences.insert("<startup-quarantine>".into(), fence); }
            state.finish_discovery_reconciliation();
            state.run(receiver)
        });
        Ok(Self {
            sender,
            join: Mutex::new(Some(join)),
            retained_capability_cleanup: Mutex::new(Vec::new()),
            unresolved_cleanup: Mutex::new(Vec::new()),
            unsent_cleanup_authorities: Mutex::new(Vec::new()),
        })
    }

    #[cfg(test)]
    pub(in crate::launcher) fn new_with_persistent_ledger_and_precommit_store_for_test(
        recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
        mut ledger: PersistentRecoveryLedger,
        precommit_store: Arc<Mutex<PreCommitRuntimeStore>>,
    ) -> Self {
        {
            let mut store = precommit_store
                .lock()
                .expect("test precommit store must be lockable");
            let _ = store.reconcile_startup(Some(&ledger));
        }
        StartupRecoveryCoordinator::new(recovery_provider.as_ref()).reconcile(&mut ledger);
        let (sender, receiver) = mpsc::channel();
        let ledger = Arc::new(Mutex::new(ledger));
        let join = thread::spawn(move || {
            SupervisorLoopState::new(
                SeatRegistry::default(),
                recovery_provider,
                Arc::new(LinuxRecoveryAdminHost),
                Some(ledger),
                Some(precommit_store),
            )
            .run(receiver)
        });
        Self {
            sender,
            join: Mutex::new(Some(join)),
            retained_capability_cleanup: Mutex::new(Vec::new()),
            unresolved_cleanup: Mutex::new(Vec::new()),
            unsent_cleanup_authorities: Mutex::new(Vec::new()),
        }
    }

    #[cfg(all(test, feature = "supervisor-test-fixtures"))]
    pub(in crate::launcher) fn new_with_persistent_ledger_and_admin_host(
        recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
        mut ledger: PersistentRecoveryLedger,
        recovery_admin_host: RecoveryAdminHostRef,
    ) -> Self {
        let precommit_store = Some(open_fixture_precommit_store(&ledger));
        StartupRecoveryCoordinator::new(recovery_provider.as_ref()).reconcile(&mut ledger);
        let (sender, receiver) = mpsc::channel();
        let ledger = Arc::new(Mutex::new(ledger));
        let join = thread::spawn(move || {
            SupervisorLoopState::new(
                SeatRegistry::default(),
                recovery_provider,
                recovery_admin_host,
                Some(ledger),
                precommit_store,
            )
            .run(receiver)
        });
        Self {
            sender,
            join: Mutex::new(Some(join)),
            retained_capability_cleanup: Mutex::new(Vec::new()),
            unresolved_cleanup: Mutex::new(Vec::new()),
            unsent_cleanup_authorities: Mutex::new(Vec::new()),
        }
    }

    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    #[allow(dead_code)]
    pub(in crate::launcher) fn new_with_persistent_ledger_fixture(
        recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
        mut ledger: PersistentRecoveryLedger,
        discover_fixture_seat: bool,
    ) -> Self {
        let precommit_store = Some(open_fixture_precommit_store(&ledger));
        let startup_fence = acquire_restart_profile_fence(&precommit_store).expect("isolated fixture restart fence");
        StartupRecoveryCoordinator::new(recovery_provider.as_ref()).reconcile(&mut ledger);
        let (sender, receiver) = mpsc::channel();
        let ledger = Arc::new(Mutex::new(ledger));
        let join = thread::spawn(move || {
            let registry = if discover_fixture_seat {
                SeatRegistry::from_logind_snapshot(crate::launcher::seat_discovery::fixture_snapshot(":1.101", &["seat0"]))
            } else { SeatRegistry::default() };
            let mut state = SupervisorLoopState::new(
                registry, recovery_provider, Arc::new(LinuxRecoveryAdminHost), Some(ledger), precommit_store,
            );
            if let Some(fence) = startup_fence { state.profile_capture_fences.insert("<startup-quarantine>".into(), fence); }
            if discover_fixture_seat { state.finish_discovery_reconciliation(); }
            state.run(receiver)
        });
        Self {
            sender,
            join: Mutex::new(Some(join)),
            retained_capability_cleanup: Mutex::new(Vec::new()),
            unresolved_cleanup: Mutex::new(Vec::new()),
            unsent_cleanup_authorities: Mutex::new(Vec::new()),
        }
    }
}

fn acquire_restart_profile_fence(store: &Option<Arc<Mutex<PreCommitRuntimeStore>>>) -> Result<Option<niralis_discovery::ProfileCaptureFence>, SessionError> {
    let Some(store) = store else { return Err(SessionError::PersistentRecoveryUnavailable); };
    let store = store.lock().map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
    if store.startup_quarantined() || store.has_capability_record() {
        niralis_discovery::try_fence_profile_captures().map(Some).map_err(|_| SessionError::PersistentRecoveryUnavailable)
    } else { Ok(None) }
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

#[cfg(all(test, feature = "supervisor-test-fixtures"))]
mod construction_tests {
    use super::*;

    #[test]
    fn fixture_constructor_accepts_an_explicit_admin_host() {
        let _ = WorkerSupervisor::new_with_persistent_ledger_and_admin_host;
    }
}

#[cfg(test)]
mod precommit_open_tests {
    use super::*;
    #[test]
    fn locked_or_invalid_precommit_store_returns_persistent_recovery_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let ledger = PersistentRecoveryLedger::open(
            root.path().join("ledger"),
            root.path().join("ledger.lock"),
        )
        .unwrap();
        let dir = root.path().join("admission");
        let lock = root.path().join("admission.lock");
        let _first = open_precommit_store_at(&ledger, &dir, &lock).unwrap();
        assert!(matches!(
            open_precommit_store_at(&ledger, &dir, &lock),
            Err(SessionError::PersistentRecoveryUnavailable)
        ));
        let link = root.path().join("symlink");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(matches!(
            open_precommit_store_at(&ledger, &link, &root.path().join("other.lock")),
            Err(SessionError::PersistentRecoveryUnavailable)
        ));
    }
}
