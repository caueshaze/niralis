use super::*;
use std::os::unix::fs::PermissionsExt;

fn write_fixture(directory: &Path, item: &PersistentRecoveryRecord) -> Vec<u8> {
    fs::create_dir_all(directory).unwrap();
    let path = directory.join(format!("{}.json", item.lifecycle_id));
    let bytes = serde_json::to_vec(item).unwrap();
    fs::write(&path, &bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    bytes
}

#[test]
fn v4_confirmed_round_trip_keeps_historical_meaning() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    let mut item = record("v4-confirmed");
    item.format_version = 4;
    item.operation_ledger.vt_disallocate = DurableVtFinalizationState::Confirmed { attempt_id: 23 };
    let bytes = write_fixture(&records, &item);

    let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();
    let loaded = ledger.records.get("v4-confirmed").unwrap();
    assert_eq!(loaded.format_version, 4);
    assert_eq!(
        loaded.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::Confirmed { attempt_id: 23 }
    );
    assert_ne!(
        loaded.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::Retained { attempt_id: 23 }
    );
    assert_eq!(fs::read(records.join("v4-confirmed.json")).unwrap(), bytes);
}

#[test]
fn loading_confirmed_or_retained_state_never_replays_vt_ioctl() {
    for (id, state, expected_policy) in [
        (
            "read-confirmed",
            DurableVtFinalizationState::Confirmed { attempt_id: 41 },
            PreviousBootOperationPolicy::HistoricalConfirmed,
        ),
        (
            "read-retained",
            DurableVtFinalizationState::Retained { attempt_id: 42 },
            PreviousBootOperationPolicy::HistoricalRetained,
        ),
    ] {
        let dir = tempdir().unwrap();
        let records = dir.path().join("records");
        let mut item = record(id);
        item.format_version = 4;
        item.operation_ledger.vt_disallocate = state;
        let before = write_fixture(&records, &item);

        let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();

        assert!(!ledger.startup_quarantined());
        assert!(ledger.records.contains_key(id));
        assert_eq!(
            fs::read(records.join(format!("{id}.json"))).unwrap(),
            before
        );
        assert_eq!(
            previous_boot_vt_operation_policy(ledger.records[id].operation_ledger.vt_disallocate),
            expected_policy
        );
    }
}

#[test]
fn old_reader_version_guard_rejects_v4_retained_fixture() {
    fn historical_v3_reader_rejects_version(version: u64) -> bool {
        version > 3
    }

    let mut item = record("format-v4");
    item.format_version = 4;
    item.operation_ledger.vt_disallocate = DurableVtFinalizationState::Retained { attempt_id: 31 };
    let bytes = serde_json::to_vec(&item).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let version = value["format_version"].as_u64().unwrap();

    assert!(!historical_v3_reader_rejects_version(3));
    assert!(historical_v3_reader_rejects_version(version));
    assert_eq!(value["format_version"].as_u64(), Some(4));
    assert_eq!(
        value["operation_ledger"]["vt_disallocate"]["Retained"]["attempt_id"],
        31
    );
}

#[test]
fn retained_update_upgrades_v3_but_read_does_not() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    let mut prior = record("v3-retained");
    prior.format_version = 3;
    prior.operation_ledger.vt_disallocate = DurableVtFinalizationState::Retained { attempt_id: 21 };
    let original = write_fixture(&records, &prior);
    {
        let ledger =
            PersistentRecoveryLedger::open(&records, dir.path().join("read-lock")).unwrap();
        assert_eq!(ledger.records["v3-retained"].format_version, 3);
        assert_eq!(
            fs::read(records.join("v3-retained.json")).unwrap(),
            original
        );
    }

    let mut pending = record("v3-update");
    pending.format_version = 3;
    pending.operation_ledger.vt_disallocate =
        DurableVtFinalizationState::IntentPersisted { attempt_id: 22 };
    write_fixture(&records, &pending);
    let mut ledger =
        PersistentRecoveryLedger::open(&records, dir.path().join("write-lock")).unwrap();
    ledger.operation_retained("v3-update", 22).unwrap();
    let updated: PersistentRecoveryRecord =
        serde_json::from_slice(&fs::read(records.join("v3-update.json")).unwrap()).unwrap();
    assert_eq!(updated.format_version, 4);
    assert_eq!(
        updated.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::Retained { attempt_id: 22 }
    );
}
