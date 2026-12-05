use super::*;

#[test]
fn seat_registry_releases_only_after_the_persisted_disposal_proof() {
    use crate::launcher::seat_discovery::fixture_snapshot;
    use crate::launcher::supervisor_loop::admission::{
        AdmissionRollbackLease, RecoveryAdmissionState, SeatRegistry,
    };
    let root = tempdir().unwrap();
    let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat0"]));
    registry
        .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
        .unwrap();
    let mut lease = registry
        .reserve(
            "seat0",
            "i1c-seat-proof".into(),
            RecoveryAdmissionState::Clear,
            crate::launcher::CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: lease.lifecycle_id().into(),
        attempt: lease.attempt_id(),
        generation: lease.generation() - 1,
    };
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store
        .create_reserved_bound(
            &scope.lifecycle,
            scope.attempt,
            &scope.seat,
            lease.generation(),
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
    let store = std::sync::Arc::new(std::sync::Mutex::new(store));
    lease
        .attach_precommit_runtime(binding, store.clone())
        .unwrap();
    let identity = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
    lease
        .mark_direct_transfer_possible(
            identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding {
                binding: [4; 32],
                verity_digest: [6; 32],
                probe_pid: 4242,
            },
        )
        .unwrap();
    let proof = crate::attempt_cancel::DirectCapabilityDisposalFacts {
        attempt: identity,
        scope,
        binding: [4; 32],
        verity_digest: [6; 32],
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
    lease.persist_direct_disposal_proof(&proof).unwrap();
    registry
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .unwrap();
    assert!(registry.is_free("seat0"));
    assert!(store.lock().unwrap().records.is_empty());
}

#[test]
fn seat_registry_retains_authority_when_disposal_proof_is_missing() {
    use crate::launcher::seat_discovery::fixture_snapshot;
    use crate::launcher::supervisor_loop::admission::{
        AdmissionRollbackLease, RecoveryAdmissionState, SeatRegistry,
    };
    let root = tempdir().unwrap();
    let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat0"]));
    registry
        .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
        .unwrap();
    let mut lease = registry
        .reserve(
            "seat0",
            "i1c-seat-no-proof".into(),
            RecoveryAdmissionState::Clear,
            crate::launcher::CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let scope = crate::profile_supervisor_candidate::AttemptBinding {
        seat: "seat0".into(),
        lifecycle: lease.lifecycle_id().into(),
        attempt: lease.attempt_id(),
        generation: lease.generation() - 1,
    };
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store
        .create_reserved_bound(
            &scope.lifecycle,
            scope.attempt,
            &scope.seat,
            lease.generation(),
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
    let store = std::sync::Arc::new(std::sync::Mutex::new(store));
    lease
        .attach_precommit_runtime(binding, store.clone())
        .unwrap();
    let identity = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
    lease
        .mark_direct_transfer_possible(
            identity,
            crate::launcher::precommit_runtime::CapabilityDisposalBinding {
                binding: [4; 32],
                verity_digest: [6; 32],
                probe_pid: 4242,
            },
        )
        .unwrap();
    assert!(registry
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .is_err());
    assert!(registry
        .reserve(
            "seat0",
            "i1c-seat-still-reserved".into(),
            RecoveryAdmissionState::Clear,
            crate::launcher::CapturedPreviousVt { number: 1 },
        )
        .is_err());
    assert!(store.lock().unwrap().records.contains_key(&scope.lifecycle));
}
