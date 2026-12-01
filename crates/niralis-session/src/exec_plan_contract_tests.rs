use std::path::PathBuf;
use std::time::Duration;

use niralis_protocol::{SessionInfo, SessionKind};

use crate::{
    LoginBackendFactory, LoginSecret, MockSessionLauncher, SerializedFileIdentity, SessionExecPlan,
    SessionExecPlanMode, SessionExecPlanValidationError, SessionLauncher,
    SessionPlanDigestAlgorithm, TrustedProfileExecContract, UnauthenticatedLoginRequest,
    UnboundLoginBackend, WorkerSessionLauncher, WorkerTransactionIdentity,
    SESSION_EXEC_PLAN_CONTRACT_VERSION, TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
};

fn sample_file_identity(inode: u64, size: u64) -> SerializedFileIdentity {
    SerializedFileIdentity {
        device: 42,
        inode,
        size,
        modified_ns: Some(1_700_000_000),
    }
}

fn sample_tx() -> WorkerTransactionIdentity {
    WorkerTransactionIdentity {
        transaction_id: "tx-lifecycle-1".into(),
        admission_attempt_id: 9,
        lifecycle_id: "tx-lifecycle-1".into(),
        seat: "seat0".into(),
        seat_generation: 3,
        stage: "reserved".into(),
    }
}

fn sample_request_binding() -> crate::LoginRequestBinding {
    crate::LoginRequestBinding {
        connection_id: "conn-1".into(),
        connection_epoch: 1,
        request_id: 1,
        seat: "seat0".into(),
    }
}

fn sample_trusted_contract() -> TrustedProfileExecContract {
    TrustedProfileExecContract {
        contract_version: TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
        authority_id: 0xdead_beef_cafe_babe_0102_0304_0506_0708,
        catalog_generation: 2,
        session_id: 0x1111_2222_3333_4444_5555_6666_7777_8888,
        desktop_entry_identity: sample_file_identity(10, 128),
        desktop_entry_digest: [0x11; 32],
        profile_id: "niri-direct".into(),
        profile_version: 1,
        digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
        profile_path: b"/etc/niralis/profiles/niri.json".to_vec(),
        profile_identity: sample_file_identity(20, 256),
        profile_digest: [0x22; 32],
        executable: b"/usr/bin/niri".to_vec(),
        executable_identity: sample_file_identity(30, 4096),
        executable_digest: [0x33; 32],
        argv: vec![b"/usr/bin/niri".to_vec(), b"--arg with spaces".to_vec()],
        request_binding: sample_request_binding(),
        request_attempt_id: 77,
        pre_admission_seat_generation: 2,
        transaction: None,
    }
}

fn sample_trusted_plan() -> SessionExecPlan {
    SessionExecPlan::trusted_profile(
        b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
        sample_trusted_contract(),
    )
}

#[test]
fn traditional_plan_round_trips_and_decodes_legacy_wire_json() {
    let legacy = r#"{"source_path":[47,115],"executable":[47,98],"argv":[[98]]}"#;
    let decoded: SessionExecPlan = serde_json::from_str(legacy).unwrap();
    assert_eq!(decoded.contract_version, SESSION_EXEC_PLAN_CONTRACT_VERSION);
    assert_eq!(decoded.mode, SessionExecPlanMode::Traditional);
    assert!(decoded.trusted_profile.is_none());
    assert!(decoded.validate().is_ok());

    let traditional = SessionExecPlan::traditional(
        b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
        b"/usr/bin/niri-session".to_vec(),
        vec![b"niri-session".to_vec()],
    );
    let json = serde_json::to_string(&traditional).unwrap();
    let round_trip: SessionExecPlan = serde_json::from_str(&json).unwrap();
    assert_eq!(round_trip, traditional);
    assert!(round_trip.validate().is_ok());
}

#[test]
fn trusted_profile_contract_round_trips_validates_bounds_and_binds_transaction() {
    let mut plan = sample_trusted_plan();
    let tx = sample_tx();
    plan.bind_transaction(tx.clone()).unwrap();
    assert!(matches!(
        plan.bind_transaction(tx.clone()),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    ));

    let json = serde_json::to_string(&plan).unwrap();
    assert!(json.contains("\"sha256\""));
    let decoded: SessionExecPlan = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, plan);
    assert!(decoded.validate_for_transaction(&tx).is_ok());

    let tx_mutations: [fn(&mut WorkerTransactionIdentity); 6] = [
        |t| t.transaction_id = "other".into(),
        |t| t.admission_attempt_id += 1,
        |t| t.lifecycle_id = "other-lifecycle".into(),
        |t| t.seat = "seat1".into(),
        |t| t.seat_generation += 1,
        |t| t.stage = "preparing".into(),
    ];
    for mutate in tx_mutations {
        let mut altered = tx.clone();
        mutate(&mut altered);
        assert_eq!(
            decoded.validate_for_transaction(&altered),
            Err(SessionExecPlanValidationError::InvalidTransactionBinding)
        );
    }

    let unbound = sample_trusted_plan();
    assert_eq!(
        unbound.validate_for_transaction(&tx),
        Err(SessionExecPlanValidationError::InvalidTransactionBinding)
    );
}

#[test]
fn contract_validation_rejects_unknown_versions_mismatches_and_bad_identities() {
    type PlanCase = (SessionExecPlanValidationError, fn(&mut SessionExecPlan));
    let cases: [PlanCase; 8] = [
        (SessionExecPlanValidationError::UnsupportedVersion, |p| {
            p.contract_version = 99
        }),
        (SessionExecPlanValidationError::UnsupportedVersion, |p| {
            p.trusted_profile.as_mut().unwrap().contract_version = 2
        }),
        (SessionExecPlanValidationError::UnsupportedVersion, |p| {
            p.trusted_profile.as_mut().unwrap().profile_version = 2
        }),
        (SessionExecPlanValidationError::MissingTrustedProfile, |p| {
            p.trusted_profile = None
        }),
        (SessionExecPlanValidationError::ModeMismatch, |p| {
            p.mode = SessionExecPlanMode::Traditional
        }),
        (SessionExecPlanValidationError::ModeMismatch, |p| {
            p.executable = b"/usr/bin/other".to_vec()
        }),
        (SessionExecPlanValidationError::InvalidIdentity, |p| {
            p.trusted_profile.as_mut().unwrap().authority_id = 0
        }),
        (SessionExecPlanValidationError::InvalidIdentity, |p| {
            p.trusted_profile.as_mut().unwrap().profile_identity.size = 65_537
        }),
    ];
    for (expected, mutate) in cases {
        let mut plan = sample_trusted_plan();
        mutate(&mut plan);
        assert_eq!(plan.validate_contract(), Err(expected));
    }

    let unknown_alg_json = serde_json::to_string(&sample_trusted_plan())
        .unwrap()
        .replace("\"sha256\"", "\"sha512\"");
    assert!(serde_json::from_str::<SessionExecPlan>(&unknown_alg_json).is_err());
}

struct PanicFactory;
impl LoginBackendFactory for PanicFactory {
    fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, crate::SessionError> {
        panic!("launcher must reject trusted profile before creating backend");
    }
}

#[test]
fn operational_validation_blocks_trusted_profile_across_launchers() {
    let mut plan = sample_trusted_plan();
    plan.bind_transaction(sample_tx()).unwrap();
    assert_eq!(
        plan.validate(),
        Err(SessionExecPlanValidationError::TrustedProfileExecutionDisabled)
    );

    let request = UnauthenticatedLoginRequest {
        expected_launch_mode: crate::SessionExecPlanMode::Traditional,
        username: "test".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
        attempt_id: 77,
        launch_plan: Some(plan),
        pam_service: Some("niralis".into()),
        connection: Some(sample_request_binding()),
    };
    assert!(request.validate().is_err());
    assert!(MockSessionLauncher
        .begin_login(
            request.clone(),
            LoginSecret::new("pw".into()),
            &PanicFactory
        )
        .is_err());

    let worker = WorkerSessionLauncher::new(
        PathBuf::from("/nonexistent/worker"),
        PathBuf::from("/nonexistent/child"),
        PathBuf::from("/nonexistent/probe"),
        Duration::from_millis(50),
        Vec::new(),
    )
    .unwrap();
    assert!(worker
        .begin_login(request, LoginSecret::new("pw".into()), &PanicFactory)
        .is_err());
}
