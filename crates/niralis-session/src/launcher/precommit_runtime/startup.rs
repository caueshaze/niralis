use super::types::PreCommitStartupFailure;
use super::*;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PreCommitStartupSummary {
    pub(crate) cleared: usize,
    pub(crate) quarantined: usize,
}

impl PreCommitRuntimeStore {
    pub(crate) fn reconcile_startup(
        &mut self,
        ledger: Option<&PersistentRecoveryLedger>,
    ) -> PreCommitStartupSummary {
        let mut summary = PreCommitStartupSummary::default();
        let current_boot = match recovery::current_boot_id() {
            Ok(value) => value,
            Err(_) => {
                self.startup_failure
                    .get_or_insert(PreCommitStartupFailure::Infrastructure);
                self.startup_quarantined = true;
                summary.quarantined = self.records.len().max(1);
                return summary;
            }
        };
        let records = self.records.values().cloned().collect::<Vec<_>>();
        for record in records {
            if record.handoff_committed {
                if !exact_a3_record_exists(ledger, &record) {
                    self.startup_quarantined_seats.insert(record.seat.clone());
                    summary.quarantined += 1;
                    continue;
                }
                if self.remove_record_by_id(&record.lifecycle_id).is_ok() {
                    summary.cleared += 1;
                } else {
                    self.startup_failure
                        .get_or_insert(PreCommitStartupFailure::Infrastructure);
                    self.startup_quarantined_seats.insert(record.seat.clone());
                    summary.quarantined += 1;
                }
                continue;
            }
            // A worker PID or ledger entry alone does not prove that no other
            // process still has an executable capability. Retain the durable
            // record and block admission until a future authoritative policy.
            if record.capability_attempt {
                if self.has_reconstructible_disposal_proof(&record) {
                    if self.remove_record_by_id(&record.lifecycle_id).is_ok() {
                        summary.cleared += 1;
                    } else {
                        self.startup_failure
                            .get_or_insert(PreCommitStartupFailure::Infrastructure);
                        self.startup_quarantined_seats.insert(record.seat.clone());
                        summary.quarantined += 1;
                    }
                    continue;
                }
                self.startup_quarantined_seats.insert(record.seat.clone());
                summary.quarantined += 1;
                continue;
            }
            if record.boot_id != current_boot {
                summary.cleared +=
                    usize::from(self.remove_record_by_id(&record.lifecycle_id).is_ok());
                if !self.records.contains_key(&record.lifecycle_id) {
                    continue;
                }
                self.startup_failure
                    .get_or_insert(PreCommitStartupFailure::Infrastructure);
                self.startup_quarantined = true;
                summary.quarantined += 1;
                continue;
            }
            match inspect_worker_identity(&record) {
                WorkerIdentityStatus::Absent => clear_or_quarantine(self, &record, &mut summary),
                WorkerIdentityStatus::Exact => {
                    if kill_exact_pid(&record).is_ok()
                        && self.remove_record_by_id(&record.lifecycle_id).is_ok()
                    {
                        summary.cleared += 1;
                    } else {
                        self.startup_failure
                            .get_or_insert(PreCommitStartupFailure::Infrastructure);
                        self.startup_quarantined_seats.insert(record.seat.clone());
                        summary.quarantined += 1;
                    }
                }
                WorkerIdentityStatus::Indeterminate => {
                    self.startup_quarantined_seats.insert(record.seat.clone());
                    summary.quarantined += 1;
                }
            }
        }
        if summary.quarantined > 0 {
            self.startup_quarantined = true;
        }
        summary
    }
}

fn exact_a3_record_exists(
    ledger: Option<&PersistentRecoveryLedger>,
    record: &PreCommitRuntimeRecord,
) -> bool {
    ledger
        .and_then(|ledger| {
            ledger.records().find(|a3| {
                a3.lifecycle_id == record.lifecycle_id
                    && a3.seat == record.seat
                    && a3.created_boot_id == record.boot_id
            })
        })
        .is_some()
}

fn clear_or_quarantine(
    store: &mut PreCommitRuntimeStore,
    record: &PreCommitRuntimeRecord,
    summary: &mut PreCommitStartupSummary,
) {
    if store.remove_record_by_id(&record.lifecycle_id).is_ok() {
        summary.cleared += 1;
    } else {
        store
            .startup_failure
            .get_or_insert(PreCommitStartupFailure::Infrastructure);
        store.startup_quarantined_seats.insert(record.seat.clone());
        summary.quarantined += 1;
    }
}

#[cfg(test)]
#[test]
fn d2_corruption_classification_survives_later_cleanup_io_failure() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("records");
    let lock = root.path().join("lock");
    {
        let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
        store.create_reserved("missing", 1, "seat0", 1).unwrap();
    }
    std::fs::write(directory.join("bad.json"), b"corrupt").unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    std::fs::remove_file(directory.join("missing.json")).unwrap();
    store.reconcile_startup(None);
    assert_eq!(
        store.startup_failure,
        Some(PreCommitStartupFailure::InvalidRecords)
    );
    assert!(matches!(
        store.startup_capture_state(),
        Err(crate::SessionError::PersistentRecoveryInvalid)
    ));
}
