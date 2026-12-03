use crate::{
    LoginRequestBinding, SerializedFileIdentity, SessionError, SessionExecPlan,
    SessionExecPlanMode, SessionExecPlanValidationError, SessionPlanDigestAlgorithm,
    TrustedProfileExecContract, WorkerEnvelope, WorkerRequest, WorkerTransactionIdentity,
    MAX_WORKER_MESSAGE_BYTES, TRUSTED_PROFILE_EXEC_CONTRACT_VERSION, WORKER_PROTOCOL_VERSION,
    WORKER_TRANSACTION_STAGE_RESERVED,
};

pub(crate) fn req_binding() -> LoginRequestBinding {
    LoginRequestBinding {
        connection_id: "conn-1".into(),
        connection_epoch: 1,
        request_id: 1,
        seat: "seat0".into(),
    }
}

pub(crate) fn tx_identity() -> WorkerTransactionIdentity {
    WorkerTransactionIdentity {
        transaction_id: "tx-lifecycle-1".into(),
        admission_attempt_id: 9,
        lifecycle_id: "tx-lifecycle-1".into(),
        seat: "seat0".into(),
        seat_generation: 3,
        stage: WORKER_TRANSACTION_STAGE_RESERVED.into(),
    }
}

pub(crate) fn profile_plan() -> SessionExecPlan {
    SessionExecPlan::trusted_profile(
        b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
        TrustedProfileExecContract {
            contract_version: TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
            authority_id: 99,
            catalog_generation: 1,
            session_id: 77,
            desktop_entry_identity: SerializedFileIdentity {
                device: 1,
                inode: 10,
                size: 128,
                modified_ns: Some(1),
            },
            desktop_entry_digest: [0x11; 32],
            profile_id: "niri-direct".into(),
            profile_version: 1,
            digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
            profile_path: b"/etc/niralis/profiles/niri.json".to_vec(),
            profile_identity: SerializedFileIdentity {
                device: 1,
                inode: 20,
                size: 256,
                modified_ns: Some(1),
            },
            profile_digest: [0x22; 32],
            executable: b"/usr/bin/niri".to_vec(),
            executable_identity: SerializedFileIdentity {
                device: 1,
                inode: 30,
                size: 4096,
                modified_ns: Some(1),
            },
            executable_digest: [0x33; 32],
            argv: vec![b"/usr/bin/niri".to_vec()],
            request_binding: req_binding(),
            request_attempt_id: 77,
            pre_admission_seat_generation: 2,
            transaction: None,
        },
    )
}

#[test]
fn stage_and_worker_connection_authority_mismatches_are_rejected() {
    let mut plan = profile_plan();
    let mut bad_stage = tx_identity();
    bad_stage.stage = "preparing".into();
    assert_eq!(
        plan.bind_worker_transaction(&bad_stage, Some(&req_binding())),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );

    let mut wrong_conn = req_binding();
    wrong_conn.connection_epoch += 1;
    assert_eq!(
        plan.validate_request_binding(77, Some(&wrong_conn)),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );
    assert_eq!(
        plan.validate_request_binding(78, Some(&req_binding())),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );
    assert_eq!(
        plan.bind_worker_transaction(&tx_identity(), Some(&wrong_conn)),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );
    assert_eq!(
        plan.bind_worker_transaction(&tx_identity(), None),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );

    let mut bad_gen = tx_identity();
    bad_gen.seat_generation = 2; // matches pre_admission rather than pre_admission + 1
    assert_eq!(
        plan.bind_worker_transaction(&bad_gen, Some(&req_binding())),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );

    plan.bind_worker_transaction(&tx_identity(), Some(&req_binding()))
        .unwrap();
    assert!(plan
        .validate_for_worker_transaction(&tx_identity(), Some(&req_binding()))
        .is_ok());
    assert_eq!(
        plan.validate_for_worker_transaction(&tx_identity(), Some(&wrong_conn)),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );
}

#[test]
fn expected_mode_blocks_stripped_json_downgrade_and_frame_limits_reject_oversized_wire() {
    let stripped_legacy_json = r#"{"source_path":[47,115],"executable":[47,98],"argv":[[47,98]]}"#;
    let decoded = SessionExecPlan::from_bounded_json_slice(stripped_legacy_json.as_bytes())
        .expect("legacy payload decodes under default mode");
    assert_eq!(
        decoded.validate_for_expected_mode(SessionExecPlanMode::TrustedProfile),
        Err(SessionExecPlanValidationError::ModeMismatch)
    );

    let oversized_plan = vec![b'a'; MAX_WORKER_MESSAGE_BYTES + 1];
    assert_eq!(
        SessionExecPlan::from_bounded_json_slice(&oversized_plan),
        Err(SessionExecPlanValidationError::InvalidShape)
    );

    let mut oversized_wire = serde_json::to_vec(&WorkerEnvelope {
        version: WORKER_PROTOCOL_VERSION,
        message: "pad",
    })
    .unwrap();
    oversized_wire.resize(MAX_WORKER_MESSAGE_BYTES + 10, b' ');
    oversized_wire.push(b'\n');
    let mut reader = std::io::Cursor::new(oversized_wire);
    assert!(matches!(
        crate::read_envelope::<WorkerRequest, _>(&mut reader),
        Err(SessionError::WorkerProtocolFailed)
    ));
}

#[test]
fn r3_external_stripped_plan_is_rejected_at_worker_envelope_boundary() {
    let mut plan = profile_plan();
    plan.bind_worker_transaction(&tx_identity(), Some(&req_binding()))
        .unwrap();
    let request = crate::WorkerPamSessionRequest { probe_rendezvous: None,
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
    let mut json = serde_json::to_value(WorkerEnvelope {
        version: WORKER_PROTOCOL_VERSION,
        message: WorkerRequest::PamSession(request),
    })
    .unwrap();
    let pam = &mut json["message"]["PamSession"];
    pam["launch_plan"].as_object_mut().unwrap().remove("mode");
    pam["launch_plan"]
        .as_object_mut()
        .unwrap()
        .remove("trusted_profile");
    let mut wire = serde_json::to_vec(&json).unwrap();
    wire.push(b'\n');
    let decoded =
        crate::read_envelope::<WorkerRequest, _>(&mut std::io::Cursor::new(wire)).unwrap();
    let WorkerRequest::PamSession(pam) = decoded.message else {
        panic!("PAM request")
    };
    assert_eq!(
        pam.launch_plan
            .validate_for_expected_mode(pam.expected_launch_mode),
        Err(SessionExecPlanValidationError::ModeMismatch)
    );
    // The intent itself is mandatory even though legacy traditional plan fields are not.
    json["message"]["PamSession"]
        .as_object_mut()
        .unwrap()
        .remove("expected_launch_mode");
    let mut wire = serde_json::to_vec(&json).unwrap();
    wire.push(b'\n');
    assert!(crate::read_envelope::<WorkerRequest, _>(&mut std::io::Cursor::new(wire)).is_err());
}

#[test]
fn legacy_traditional_plan_remains_valid_with_explicit_traditional_intent() {
    let plan = SessionExecPlan::from_bounded_json_slice(
        br#"{"source_path":[47,115],"executable":[47,98],"argv":[[47,98]]}"#,
    )
    .unwrap();
    assert!(plan
        .validate_for_expected_mode(SessionExecPlanMode::Traditional)
        .is_ok());
}

#[test]
fn v16_capability_binding_changes_with_transaction_and_rejects_mismatch() {
    let mut plan = profile_plan();
    plan.bind_worker_transaction(&tx_identity(), Some(&req_binding()))
        .unwrap();
    let mut request = crate::WorkerPamSessionRequest { probe_rendezvous: None,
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
