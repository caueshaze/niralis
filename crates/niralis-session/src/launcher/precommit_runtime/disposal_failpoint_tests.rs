use super::*;
use crate::launcher::precommit_runtime::failpoint::{
    PreCommitFailpointDisposition, PreCommitFailpointTarget,
};
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn failed_disposal_proof_persistence_keeps_record_quarantined_after_restart() {
    let root = tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("lock");
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "i1c-disposal-eio".into(),
        attempt: 34,
        generation: 2,
    };
    let mut store = PreCommitRuntimeStore::open(&records, &lock).unwrap();
    let controller = store.arm_persistence_failpoint_for_test(
        PreCommitFailpointTarget {
            seat: scope.seat.clone(),
            expected_seat_generation: 3,
            expected_admission_attempt_id: scope.attempt,
            expected_lifecycle_id: Some(scope.lifecycle.clone()),
            target_stage: "capability_disposed",
            target_sequence: 3,
        },
        Duration::from_secs(2),
    );
    let binding = store
        .create_reserved_bound(
            &scope.lifecycle,
            scope.attempt,
            &scope.seat,
            3,
            true,
            Some(scope.clone()),
        )
        .unwrap();
    let binding = store
        .update_stage(
            binding,
            "worker_attached",
            Some(&scope.lifecycle),
            Some(std::process::id()),
        )
        .unwrap();
    let identity = crate::AttemptCancelIdentity::new(11, scope.attempt).unwrap();
    let binding = store
        .mark_disposal_required(
            binding,
            identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding::fixture(
                [5; 32], [8; 32], 4242,
            ),
        )
        .unwrap();
    let proof = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: identity,
        scope,
        binding: [5; 32],
        verity_digest: [8; 32],
        probe_pid: 4242,
        local_reference_closed: true,
        launcher_endpoint_exclusive_and_closed: true,
        probe_endpoint_exclusive_and_closed: true,
        queued_references_discarded: true,
        exact_probe_and_carriers_terminated: true,
        no_export_invariant_held: true,
    }
    .prove()
    .unwrap();
    let (result_tx, result_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = store.persist_disposal_proof(binding, &proof);
        drop(store);
        result_tx.send(result.is_err()).unwrap();
    });
    let hit = controller.wait_hit(Duration::from_secs(2)).unwrap();
    assert_eq!(hit.record.stage, "capability_disposed");
    controller
        .decide(PreCommitFailpointDisposition::InjectEio)
        .unwrap();
    assert!(result_rx.recv_timeout(Duration::from_secs(2)).unwrap());

    let mut reopened = PreCommitRuntimeStore::open(&records, &lock).unwrap();
    let summary = reopened.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(reopened.records.contains_key(&hit.record.lifecycle_id));
    assert!(reopened
        .records
        .get(&hit.record.lifecycle_id)
        .unwrap()
        .disposal_proof
        .is_none());
    assert!(reopened.seat_startup_quarantined("seat0"));
}
