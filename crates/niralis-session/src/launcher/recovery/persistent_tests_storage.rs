use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn v1_record_remains_readable_without_rewrite() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    let mut old = record("v1-record");
    old.format_version = 1;
    let mut ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();
    ledger.create(old).unwrap();
    drop(ledger);
    let bytes_before = fs::read(records.join("v1-record.json")).unwrap();
    let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock-2")).unwrap();
    assert_eq!(ledger.records().next().unwrap().format_version, 1);
    assert_eq!(
        fs::read(records.join("v1-record.json")).unwrap(),
        bytes_before
    );
}

#[test]
fn representative_v1_v2_and_v3_ledgers_are_read_without_rewrite() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    fs::create_dir_all(&records).unwrap();
    let mut original_bytes = Vec::new();

    for (version, id) in [(1, "format-v1"), (2, "format-v2"), (3, "format-v3")] {
        let mut item = record(id);
        item.format_version = version;
        if version < 3 {
            item.console_identity = DurableConsoleIdentity::LegacyInsufficientConsoleIdentity;
        }
        if version == 3 {
            item.operation_ledger.vt_disallocate =
                DurableVtFinalizationState::Confirmed { attempt_id: 13 };
        }
        let mut fixture = serde_json::to_value(&item).unwrap();
        if version < 3 {
            let fields = fixture.as_object_mut().unwrap();
            for field in [
                "console_identity",
                "seat_generation",
                "launcher_starttime",
                "launcher_executable",
                "target_vt",
                "vt_cleanup_snapshot",
                "vt_busy_provenance",
                "vt_recovery_attempts",
            ] {
                fields.remove(field);
            }
        }
        let bytes = serde_json::to_vec(&fixture).unwrap();
        let path = records.join(format!("{id}.json"));
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        original_bytes.push((id, bytes));
    }

    let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();

    for (id, bytes) in original_bytes {
        let loaded = ledger.records.get(id).expect("fixture should load");
        assert_eq!(
            loaded.format_version,
            id.chars().last().unwrap().to_digit(10).unwrap()
        );
        assert_eq!(fs::read(records.join(format!("{id}.json"))).unwrap(), bytes);
    }
    assert!(matches!(
        ledger
            .records
            .get("format-v3")
            .unwrap()
            .operation_ledger
            .vt_disallocate,
        DurableVtFinalizationState::Confirmed { attempt_id: 13 }
    ));
}

#[test]
fn reading_v3_retained_is_read_only_and_deliberate_retained_update_writes_v4() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    fs::create_dir_all(&records).unwrap();
    let mut pending_v3 = record("v3-update");
    pending_v3.format_version = 3;
    pending_v3.operation_ledger.vt_disallocate =
        DurableVtFinalizationState::IntentPersisted { attempt_id: 22 };
    fs::create_dir_all(&records).unwrap();
    let fixture_path = records.join("v3-update.json");
    fs::write(&fixture_path, serde_json::to_vec(&pending_v3).unwrap()).unwrap();
    fs::set_permissions(&fixture_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut ledger =
        PersistentRecoveryLedger::open(&records, dir.path().join("write-lock")).unwrap();
    ledger.operation_retained("v3-update", 22).unwrap();
    let updated_bytes = fs::read(records.join("v3-update.json")).unwrap();
    let updated: PersistentRecoveryRecord = serde_json::from_slice(&updated_bytes).unwrap();

    assert_eq!(updated.format_version, 4);
    assert!(matches!(
        updated.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::Retained { attempt_id: 22 }
    ));
}

#[test]
fn symlink_and_filename_mismatch_are_quarantined_without_deletion() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    fs::create_dir_all(&records).unwrap();
    let target = dir.path().join("target.json");
    fs::write(&target, br#"{"format_version":99}"#).unwrap();
    std::os::unix::fs::symlink(&target, records.join("link.json")).unwrap();
    let mismatch = record("actual-id");
    fs::write(
        records.join("other-id.json"),
        serde_json::to_vec(&mismatch).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        records.join("other-id.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();
    assert!(ledger.startup_quarantined());
    assert!(records.join("link.json").exists());
    assert!(records.join("other-id.json").exists());
}

#[test]
fn previous_boot_record_is_classified_for_exact_seat() {
    let old = record("previous");
    let mut current = record("current");
    current.seat = old.seat.clone();
    current.created_boot_id = "boot-current".into();
    let results = vec![
        DurableRecoveryRecordReadResult::ValidPreviousBoot {
            path: PathBuf::from("previous.json"),
            record: old,
        },
        DurableRecoveryRecordReadResult::ValidSameBoot {
            path: PathBuf::from("current.json"),
            record: current,
        },
    ];
    let classification =
        classify_recovery_record_set(&results, &BootIdentity::parse("boot-current").unwrap());
    assert!(classification.seat_blocked("seat0"));
    assert!(classification
        .conflicts
        .contains(&RecordConflictReason::SameSeatSameBootPrecedence));
}

#[test]
fn unsupported_neighbor_is_global_quarantine() {
    let result = DurableRecoveryRecordReadResult::UnsupportedVersion {
        path: PathBuf::from("future.json"),
        version: 99,
    };
    let classification =
        classify_recovery_record_set(&[result], &BootIdentity::parse("boot-current").unwrap());
    assert!(classification.global_quarantine);
}

#[test]
fn future_format_is_rejected_and_preserved_without_replay() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    fs::create_dir_all(&records).unwrap();
    let path = records.join("future-format.json");
    let bytes = br#"{"format_version":5,"lifecycle_id":"future-format","operation_ledger":{"vt_disallocate":{"IntentPersisted":{"attempt_id":99}}}}"#;
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();

    assert!(ledger.startup_quarantined());
    assert!(!ledger.records.contains_key("future-format"));
    assert!(ledger.read_results().iter().any(|result| matches!(
        result,
        DurableRecoveryRecordReadResult::UnsupportedVersion { version: 5, .. }
    )));
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn recovery_lock_inode_survives_ledger_replacement() {
    use std::os::unix::fs::MetadataExt;
    let root = tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("recovery.lock");
    let ledger = PersistentRecoveryLedger::open(&records, &lock).unwrap();
    let inode = fs::metadata(&lock).unwrap().ino();
    drop(ledger);
    let _next = PersistentRecoveryLedger::open(&records, &lock).unwrap();
    assert_eq!(fs::metadata(&lock).unwrap().ino(), inode);
}

#[test]
fn ledger_operations_remain_bound_to_opened_directory_after_path_replacement() {
    use std::os::unix::fs::symlink;
    let root = tempdir().unwrap();
    let records = root.path().join("records");
    let moved = root.path().join("original");
    let replacement = root.path().join("replacement");
    let mut ledger = PersistentRecoveryLedger::open(&records, root.path().join("lock")).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::rename(&records, &moved).unwrap();
    symlink(&replacement, &records).unwrap();
    ledger.create(record("pinned")).unwrap();
    assert!(moved.join("pinned.json").exists());
    assert!(!replacement.join("pinned.json").exists());
}
