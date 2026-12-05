fn arm_owned_pipeline_fault(
    store: &mut PreCommitRuntimeStore,
    scope: &crate::profile_supervisor_candidate::AttemptBinding,
    case: &str,
) -> Option<std::thread::JoinHandle<()>> {
    if case != "persist-eio" {
        return None;
    }
    use super::failpoint::{PreCommitFailpointDisposition, PreCommitFailpointTarget};
    use std::time::Duration;
    let controller = store.arm_persistence_failpoint_for_test(
        PreCommitFailpointTarget {
            seat: scope.seat.clone(),
            expected_seat_generation: scope.generation + 1,
            expected_admission_attempt_id: scope.attempt,
            expected_lifecycle_id: Some(scope.lifecycle.clone()),
            target_stage: "capability_disposed",
            target_sequence: 3,
        },
        Duration::from_secs(5),
    );
    Some(std::thread::spawn(move || {
        let hit = controller.wait_hit(Duration::from_secs(10)).unwrap();
        assert!(hit.record.disposal_proof.is_some());
        controller.decide(PreCommitFailpointDisposition::InjectEio).unwrap();
    }))
}
