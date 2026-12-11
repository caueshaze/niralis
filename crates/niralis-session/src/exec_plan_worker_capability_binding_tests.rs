use super::*;

#[test]
fn v16_capability_binding_changes_with_transaction_and_rejects_mismatch() {
    let mut plan = profile_plan();
    plan.bind_worker_transaction(&tx_identity(), Some(&req_binding()))
        .unwrap();
    let mut request = crate::WorkerPamSessionRequest {
        probe_rendezvous: None,
        expected_verity: None,
        request: crate::SessionRequest {
            username: "audit".into(),
            session: niralis_protocol::SessionInfo {
                id: "fixture".into(),
                name: "Fixture".into(),
                kind: niralis_protocol::SessionKind::Wayland,
            },
        },
        connection: Some(req_binding()),
        expected_launch_mode: SessionExecPlanMode::TrustedProfile,
        launch_plan: Box::new(plan),
        pam_service: "unused".into(),
        password: crate::WorkerSecret::new("unused".into()),
        session_child_path: Box::new("/child".into()),
        session_probe_path: Box::new("/probe".into()),
        control_path: Box::new("".into()),
        worker_id: "tx-lifecycle-1".into(),
        launcher_pid: std::process::id(),
        transaction: Box::new(tx_identity()),
    };
    let expected = crate::capability_transport::worker_binding(&request).unwrap();
    assert_ne!(expected, [0; 32]);
    request.transaction.seat_generation += 1;
    assert!(crate::capability_transport::worker_binding(&request).is_err());
    request.transaction.seat_generation -= 1;
    request
        .launch_plan
        .trusted_profile
        .as_mut()
        .unwrap()
        .profile_digest[0] ^= 1;
    let changed = crate::capability_transport::worker_binding(&request).unwrap();
    assert_ne!(expected, changed);
}
