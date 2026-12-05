use super::*;

#[test]
fn complete_disposal_proof_is_persisted_and_reconstructed_before_admission_unquarantines() {
    let root = tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("lock");
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "i1c-proof-restart".into(),
        attempt: 31,
        generation: 7,
    };
    let mut store = PreCommitRuntimeStore::open(&records, &lock).unwrap();
    let binding = store
        .create_reserved_bound(
            &scope.lifecycle,
            scope.attempt,
            &scope.seat,
            8,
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
    let identity = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
    let binding = store
        .mark_disposal_required(
            binding,
            identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding {
                binding: [3; 32],
                verity_digest: [7; 32],
                probe_pid: 4242,
            },
        )
        .unwrap();
    let (cancel, _) = crate::AttemptCancelState::new(identity);
    assert_eq!(
        cancel.request_cancel(),
        crate::CancellationRequest::Accepted
    );
    cancel.fixture_mark_direct_transfer_uncertain([3; 32], [7; 32], 4242);
    let proof = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: identity,
        scope: scope.clone(),
        binding: [3; 32],
        verity_digest: [7; 32],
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
    let _binding = store.persist_disposal_proof(binding, &proof).unwrap();
    cancel.complete_direct_disposal(proof).unwrap();
    assert_eq!(
        cancel.confirm_recovery(crate::RecoveryOutcome::Completed),
        Ok(())
    );
    drop(store);

    let mut recovered = PreCommitRuntimeStore::open(&records, &lock).unwrap();
    let summary = recovered.reconcile_startup(None);
    assert_eq!(summary.cleared, 1);
    assert_eq!(summary.quarantined, 0);
    assert!(recovered.records.is_empty());
    assert!(!recovered.seat_startup_quarantined("seat0"));
}

#[test]
fn incomplete_disposal_evidence_keeps_record_and_seat_quarantined_after_restart() {
    let root = tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("lock");
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "i1c-no-proof".into(),
        attempt: 32,
        generation: 2,
    };
    let mut store = PreCommitRuntimeStore::open(&records, &lock).unwrap();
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
    let identity = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
    let binding = store
        .mark_disposal_required(
            binding,
            identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding {
                binding: [3; 32],
                verity_digest: [7; 32],
                probe_pid: 4242,
            },
        )
        .unwrap();
    let (cancel, _) = crate::AttemptCancelState::new(identity);
    assert_eq!(
        cancel.request_cancel(),
        crate::CancellationRequest::Accepted
    );
    cancel.fixture_mark_direct_transfer_uncertain([3; 32], [7; 32], 4242);
    let partial = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: identity,
        scope,
        binding: [3; 32],
        verity_digest: [7; 32],
        probe_pid: 4242,
        local_reference_closed: true,
        launcher_endpoint_exclusive_and_closed: true,
        probe_endpoint_exclusive_and_closed: true,
        queued_references_discarded: false,
        exact_probe_and_carriers_terminated: true,
        no_export_invariant_held: true,
    };
    assert!(partial.prove().is_err());
    assert!(cancel
        .confirm_recovery(crate::RecoveryOutcome::Completed)
        .is_err());
    assert!(store.remove(&binding).is_err());
    drop(store);

    let mut recovered = PreCommitRuntimeStore::open(&records, &lock).unwrap();
    let summary = recovered.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(recovered.records.contains_key("i1c-no-proof"));
    assert!(recovered.seat_startup_quarantined("seat0"));
}

#[test]
fn disposal_proof_with_different_request_identity_is_rejected() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "i1c-request-mismatch".into(),
        attempt: 33,
        generation: 2,
    };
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
    let persisted_identity = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
    let binding = store
        .mark_disposal_required(
            binding,
            persisted_identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding {
                binding: [3; 32],
                verity_digest: [7; 32],
                probe_pid: 4242,
            },
        )
        .unwrap();
    let mismatched_identity = crate::AttemptCancelIdentity::new(10, scope.attempt).unwrap();
    let proof = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: mismatched_identity,
        scope,
        binding: [3; 32],
        verity_digest: [7; 32],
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
    assert!(store
        .persist_disposal_proof(binding.clone(), &proof)
        .is_err());
    let wrong_capability = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: persisted_identity,
        scope: crate::profile_supervisor_candidate::AttemptBinding {
            seat: "seat0".into(),
            lifecycle: "i1c-request-mismatch".into(),
            attempt: 33,
            generation: 2,
        },
        binding: [8; 32],
        verity_digest: [7; 32],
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
    assert!(store
        .persist_disposal_proof(binding, &wrong_capability)
        .is_err());
}
