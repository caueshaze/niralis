#[cfg(all(test, feature = "supervisor-test-fixtures"))]
mod construction_tests {
    use super::super::*;

    #[test]
    fn fixture_constructor_accepts_an_explicit_admin_host() {
        let _ = WorkerSupervisor::new_with_persistent_ledger_and_admin_host;
    }
}

#[cfg(test)]
mod precommit_open_tests {
    use super::super::*;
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
