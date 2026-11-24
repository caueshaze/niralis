use super::*;

#[test]
fn worker_vt_cleanup_journal_preserves_prepared_snapshot_until_confirmation() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    let mut ledger = PersistentRecoveryLedger::open(&records, dir.path().join("lock")).unwrap();
    ledger.create(record("lifecycle-terminal-vt")).unwrap();
    ledger
        .worker_vt_cleanup_intent("lifecycle-terminal-vt", 2)
        .unwrap();

    let snapshot = crate::VtCleanupSnapshot {
        target_vt: 2,
        previous_vt: 1,
        before_close: Default::default(),
        target_closed_at_boottime_ns: 9,
        captured_at_boottime_ns: 10,
        active_vt: 1,
        state_mask: 1,
        target_is_foreground: false,
        target_in_use: Some(false),
        inspection_failures: Vec::new(),
    };
    ledger
        .worker_vt_cleanup_result(
            "lifecycle-terminal-vt",
            2,
            crate::TerminalVtCleanupResult::Prepared {
                snapshot: snapshot.clone(),
            },
        )
        .unwrap();
    let item = ledger.records().next().unwrap();
    assert_eq!(item.state, "started");
    assert_eq!(item.sequence, 3);
    assert_eq!(item.vt_cleanup_snapshot.as_ref(), Some(&snapshot));
    assert_eq!(
        item.operation_ledger.vt_cleanup_prepare,
        DurableOperationState::Confirmed { attempt_id: 2 }
    );
    assert_eq!(
        item.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::NotStarted
    );

    let final_attempt = item.sequence + 1;
    ledger
        .operation_intent("lifecycle-terminal-vt", "vt_disallocate", final_attempt)
        .unwrap();
    ledger
        .worker_vt_cleanup_result(
            "lifecycle-terminal-vt",
            final_attempt,
            crate::TerminalVtCleanupResult::Released,
        )
        .unwrap();
    let item = ledger.records().next().unwrap();
    assert_eq!(item.sequence, 5);
    assert_eq!(
        item.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::Retained {
            attempt_id: final_attempt
        }
    );
}

#[test]
fn legacy_finalization_intent_survives_restart_without_becoming_a_prepare_intent() {
    let dir = tempdir().unwrap();
    let records = dir.path().join("records");
    let lock = dir.path().join("lock");
    {
        let mut ledger = PersistentRecoveryLedger::open(&records, &lock).unwrap();
        ledger.create(record("lifecycle-crash-window")).unwrap();
        ledger
            .worker_vt_cleanup_intent("lifecycle-crash-window", 2)
            .unwrap();
        ledger
            .worker_vt_cleanup_result(
                "lifecycle-crash-window",
                2,
                crate::TerminalVtCleanupResult::Prepared {
                    snapshot: crate::VtCleanupSnapshot {
                        target_vt: 2,
                        previous_vt: 1,
                        before_close: Default::default(),
                        target_closed_at_boottime_ns: 9,
                        captured_at_boottime_ns: 10,
                        active_vt: 1,
                        state_mask: 1,
                        target_is_foreground: false,
                        target_in_use: Some(false),
                        inspection_failures: Vec::new(),
                    },
                },
            )
            .unwrap();
        ledger
            .operation_intent("lifecycle-crash-window", "vt_disallocate", 4)
            .unwrap();
    }
    let ledger = PersistentRecoveryLedger::open(&records, &lock).unwrap();
    let item = ledger.records().next().unwrap();
    assert!(matches!(
        item.operation_ledger.vt_cleanup_prepare,
        DurableOperationState::Confirmed { attempt_id: 2 }
    ));
    assert!(matches!(
        item.operation_ledger.vt_disallocate,
        DurableVtFinalizationState::IntentPersisted { attempt_id: 4 }
    ));
}

#[test]
fn legacy_ioctl_confirmation_and_new_retention_outcome_remain_distinct() {
    let old =
        serde_json::from_str::<DurableVtFinalizationState>(r#"{"Confirmed":{"attempt_id":7}}"#)
            .unwrap();
    assert_eq!(old, DurableVtFinalizationState::Confirmed { attempt_id: 7 });

    let retained = DurableVtFinalizationState::Retained { attempt_id: 8 };
    let encoded = serde_json::to_string(&retained).unwrap();
    assert_eq!(
        serde_json::from_str::<DurableVtFinalizationState>(&encoded).unwrap(),
        retained
    );
}
