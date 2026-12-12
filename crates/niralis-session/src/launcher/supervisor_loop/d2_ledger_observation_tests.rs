use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn d2_conflicting_ledger_histories_remain_retained_and_queries_do_not_write() {
    for previous_count in [0, 1, 2] {
        let root = tempdir().unwrap();
        let records = root.path().join("recovery");
        std::fs::create_dir(&records).unwrap();
        for (index, id) in ["conflict-one", "conflict-two"].into_iter().enumerate() {
            let mut value = record();
            value.lifecycle_id = id.into();
            value.seat_generation = 99 + index as u64;
            value.quarantine_reason = Some("persistent_record_conflict".into());
            if index < previous_count {
                value.created_boot_id = "11111111-1111-1111-1111-111111111111".into();
                value.last_updated_boot_id = value.created_boot_id.clone();
            }
            if let DurableConsoleIdentity::VtBacked(ref mut context) = value.console_identity {
                context.lifecycle_id = id.into();
                context.seat_generation = value.seat_generation;
                context.boot_id = value.created_boot_id.clone();
            }
            let path = records.join(format!("{id}.json"));
            std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let ledger = PersistentRecoveryLedger::open(&records, root.path().join("recovery.lock")).unwrap();
        assert!(!ledger.startup_quarantined());
        assert!(ledger.record_set_classification().seat_blocked("seat0"));
        let supervisor = WorkerSupervisor::new_with_persistent_ledger_fixture(Arc::new(SupervisorFixtureRecoveryProvider::successful()), ledger, true);
        assert_eq!(supervisor.seat_generation("seat0"), None);
        assert_eq!(supervisor.startup_capture_state().unwrap(), niralis_discovery::ProfileCaptureStartupState::Ready);
        let read = || ["conflict-one", "conflict-two"].map(|id| std::fs::read(records.join(format!("{id}.json"))).unwrap());
        // Existing startup reconciliation may persist quarantine; observation
        // begins after that ordered initialization and never rewrites it.
        let before = read();
        for _ in 0..3 {
            let snapshot = supervisor.observe_seat("seat0");
            assert!(snapshot.identity().is_some());
            assert_eq!(snapshot.availability(), niralis_protocol::SeatAvailability::RecoveryBlocked);
            assert_eq!(supervisor.seat_generation("seat0"), None);
        }
        assert_eq!(read(), before);
        for (index, bytes) in before.iter().enumerate() {
            let value: PersistentRecoveryRecord = serde_json::from_slice(bytes).unwrap();
            assert_eq!(value.seat_generation, 99 + index as u64);
            assert_eq!(value.quarantine_reason.as_deref(), Some("persistent_record_conflict"));
        }
    }
}
