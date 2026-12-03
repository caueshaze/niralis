use super::protocol::{
    SessionChildCommit, SessionChildEnvelope, SessionChildErrorCode, SessionChildRequest,
    SessionChildResponse, SessionChildRuntimeContext, SessionChildUnixCredentials,
    SessionChildUnixPath, SessionProbeHandoff, SessionProcessIdentityProof,
    SessionRuntimeEnvironmentProof, SESSION_CHILD_PROTOCOL_VERSION, SESSION_EXEC_PROBE_VERSION,
};
use crate::isolation::{CapabilityState, PostDropIsolationProof};
use crate::privilege_drop::{
    AppliedCredentials, PrivilegeDropError, PrivilegeDropTarget, PrivilegeDropper,
};
use std::io::Cursor;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

struct StubDropper {
    result: Result<AppliedCredentials, PrivilegeDropError>,
    calls: AtomicUsize,
    target: Mutex<Option<PrivilegeDropTarget>>,
}

fn proof() -> super::protocol::SessionChildIsolationProof {
    super::protocol::SessionChildIsolationProof::from(&PostDropIsolationProof {
        capabilities: CapabilityState {
            effective: vec![],
            permitted: vec![],
            inheritable: vec![],
            ambient: vec![],
            bounding: vec![0],
            cap_last_cap: 0,
        },
        securebits: 0,
        no_new_privs: false,
        open_fds: vec![0, 1, 2],
    })
}
fn runtime() -> SessionChildRuntimeContext {
    SessionChildRuntimeContext { probe_rendezvous: None,
        home: SessionChildUnixPath {
            bytes: b"/home/test".to_vec(),
        },
        shell: SessionChildUnixPath {
            bytes: b"/bin/bash".to_vec(),
        },
        session_type: "wayland".into(),
        session_class: "user".into(),
        session_desktop: "niri".into(),
        session_id: "niri".into(),
        runtime_dir: SessionChildUnixPath {
            bytes: b"/run/user/1000".to_vec(),
        },
        seat: "seat0".into(),
        vtnr: 1,
        dbus_session_bus_address: None,
        imported_locale: Vec::new(),
        environment: valid_environment(),
        selinux_exec_context: None,
        probe_path: SessionChildUnixPath {
            bytes: b"/probe".to_vec(),
        },
        exec_plan: niralis_session::SessionExecPlan::traditional(
            b"/source.desktop".to_vec(),
            b"/bin/true".to_vec(),
            vec![b"true".to_vec()],
        ),
    }
}

fn valid_environment() -> crate::SessionEnvironment {
    crate::SessionEnvironment::new(vec![
        ("HOME".into(), "/home/test".into()),
        ("USER".into(), "canonical-user".into()),
        ("LOGNAME".into(), "canonical-user".into()),
        ("SHELL".into(), "/bin/bash".into()),
        ("PATH".into(), super::DEFAULT_SESSION_PATH.into()),
        ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
        ("XDG_SESSION_TYPE".into(), "wayland".into()),
        ("XDG_SESSION_CLASS".into(), "user".into()),
        ("XDG_SESSION_DESKTOP".into(), "niri".into()),
        ("XDG_CURRENT_DESKTOP".into(), "niri".into()),
        ("DESKTOP_SESSION".into(), "niri".into()),
        ("XDG_SESSION_ID".into(), "niri".into()),
        ("XDG_SEAT".into(), "seat0".into()),
        ("XDG_VTNR".into(), "1".into()),
    ])
    .expect("valid sealed test environment")
}

impl PrivilegeDropper for StubDropper {
    fn drop_privileges(
        &self,
        target: &PrivilegeDropTarget,
    ) -> Result<AppliedCredentials, PrivilegeDropError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.target.lock().unwrap() = Some(target.clone());
        self.result.clone()
    }
}

fn request(uid: u32) -> Vec<u8> {
    let envelope = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildRequest::ApplyCredentials {
            canonical_username: "canonical-user".to_owned(),
            session_id: "niri".to_owned(),
            credentials: super::protocol::SessionChildUnixCredentials {
                uid,
                gid: 1000,
                supplementary_gids: vec![10, 20],
            },
            runtime: runtime(),
            terminal: None,
        },
    };
    let mut bytes = serde_json::to_vec(&envelope).expect("request should serialize");
    bytes.push(b'\n');
    bytes
}

#[test]
fn protocol_round_trip_preserves_probe_and_ready() {
    assert_eq!(SESSION_CHILD_PROTOCOL_VERSION, 14);
    let mut context = runtime();
    context.probe_rendezvous = Some(niralis_session::ProbeRendezvous {
        version: 1, address: format!("niralis-i1c-{}", "ab".repeat(32)),
        binding: [7; 32], launcher_pid: 42, attempt_id: 99,
    });
    let request = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildRequest::ApplyCredentials {
            canonical_username: "canonical-user".to_owned(),
            session_id: "niri".to_owned(),
            credentials: super::protocol::SessionChildUnixCredentials {
                uid: 1000,
                gid: 1000,
                supplementary_gids: vec![10, 20],
            },
            runtime: context,
            terminal: None,
        },
    };
    let encoded = serde_json::to_string(&request).expect("request should serialize");
    let decoded: SessionChildEnvelope<SessionChildRequest> =
        serde_json::from_str(&encoded).expect("request should deserialize");
    assert_eq!(decoded, request);

    let rejected = SessionChildResponse::Rejected {
        code: SessionChildErrorCode::UnsupportedVersion,
    };
    let encoded = serde_json::to_string(&rejected).expect("response should serialize");
    let decoded: SessionChildResponse =
        serde_json::from_str(&encoded).expect("response should deserialize");
    assert_eq!(decoded, rejected);
}

#[test]
fn sealed_probe_handoff_round_trips_with_versioned_contract() {
    let rendezvous = niralis_session::ProbeRendezvous {
        version: 1, address: format!("niralis-i1c-{}", "ab".repeat(32)),
        binding: [7; 32], launcher_pid: 42, attempt_id: 99,
    };
    let handoff = SessionProbeHandoff {
        version: SESSION_EXEC_PROBE_VERSION,
        probe_rendezvous: Some(rendezvous.clone()),
        expected_verity: None,
        capability_binding: Some(rendezvous.binding),
        capability_launcher_pid: Some(rendezvous.launcher_pid),
        capability_address: Some(rendezvous.address.clone()),
        exec_plan: runtime().exec_plan,
        environment: valid_environment(),
        selinux_exec_context: None,
    };
    let encoded = serde_json::to_vec(&handoff).expect("handoff should serialize");
    let decoded: SessionProbeHandoff =
        serde_json::from_slice(&encoded).expect("handoff should deserialize");
    assert_eq!(decoded, handoff);
    assert!(decoded.valid_contract());
    let mut wrong_version = decoded.clone();
    wrong_version.version -= 1;
    assert!(!wrong_version.valid_contract());
    let mut wrong_attempt_schema = decoded.clone();
    wrong_attempt_schema.probe_rendezvous.as_mut().unwrap().attempt_id = 0;
    assert!(!wrong_attempt_schema.valid_contract());
    let mut wrong_binding = decoded.clone();
    wrong_binding.capability_binding = Some([8; 32]);
    assert!(!wrong_binding.valid_contract());
    let mut invalid_json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    invalid_json["probe_rendezvous"]["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<SessionProbeHandoff>(invalid_json).is_err());
    assert_eq!(SESSION_CHILD_PROTOCOL_VERSION, 14);
    assert_eq!(SESSION_EXEC_PROBE_VERSION, 7);
}

#[test]
fn child_rejects_the_previous_private_protocol_version() {
    let mut payload = request(1000);
    let mut request: SessionChildEnvelope<SessionChildRequest> =
        serde_json::from_slice(&payload[..payload.len() - 1]).expect("request should parse");
    request.version = SESSION_CHILD_PROTOCOL_VERSION - 1;
    payload = serde_json::to_vec(&request).expect("request should serialize");
    payload.push(b'\n');
    let mut output = Vec::new();
    let dropper = StubDropper {
        result: Ok(AppliedCredentials {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        }),
        calls: AtomicUsize::new(0),
        target: Mutex::new(None),
    };
    assert_ne!(
        super::run_child_process_with_dropper(Cursor::new(payload), &mut output, &dropper, 42),
        0
    );
    assert_eq!(dropper.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn commit_exec_is_bounded_and_round_trips() {
    let envelope = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildCommit::Exec,
    };
    let bytes = serde_json::to_vec(&envelope).expect("commit should serialize");
    let decoded: SessionChildEnvelope<SessionChildCommit> =
        serde_json::from_slice(&bytes).expect("commit should deserialize");
    assert_eq!(decoded, envelope);
}

#[test]
fn child_core_writes_ready_from_observed_applied_credentials() {
    let dropper = StubDropper {
        result: Ok(AppliedCredentials {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        }),
        calls: AtomicUsize::new(0),
        target: Mutex::new(None),
    };
    let expectation = sealed_expectation(runtime());
    let mut output = Vec::new();
    let code = super::run_child_process_with_dropper(
        Cursor::new(request(1000)),
        &mut output,
        &dropper,
        42,
    );
    assert_eq!(code, 0);
    assert_eq!(dropper.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dropper.target.lock().unwrap().as_ref().unwrap().uid, 1000);
    let response: SessionChildEnvelope<SessionChildResponse> =
        serde_json::from_slice(&output[..output.len() - 1]).expect("response should parse");
    let report = super::validate_ready_response(response.message, &expectation, 42, false)
        .expect("ready response from child core must satisfy strict validation");
    assert_eq!(report.applied_credentials.uid, 1000);
    assert_eq!(report.applied_credentials.supplementary_gids, vec![10, 20]);
    assert_eq!(report.runtime_environment.home, expectation.runtime.home);
    assert_eq!(report.runtime_environment.user, "canonical-user");
    assert_eq!(report.runtime_environment.logname, "canonical-user");
    assert_eq!(report.runtime_environment.session_desktop, "niri");
    assert_eq!(report.runtime_environment.seat, "seat0");
    assert_eq!(report.runtime_environment.vtnr, 1);
    assert!(report
        .runtime_environment
        .forbidden_variables_present
        .is_empty());
}

#[test]
fn prepare_writer_sends_only_prepare_and_reports_write_failure() {
    let mut bytes = Vec::new();
    super::write_prepare_capability(&mut bytes).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    let decoded: SessionChildEnvelope<SessionChildCommit> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.version, SESSION_CHILD_PROTOCOL_VERSION);
    assert_eq!(decoded.message, SessionChildCommit::PrepareCapability);
    struct Failed;
    impl std::io::Write for Failed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> { Err(std::io::ErrorKind::BrokenPipe.into()) }
        fn flush(&mut self) -> std::io::Result<()> { Err(std::io::ErrorKind::BrokenPipe.into()) }
    }
    assert!(super::write_prepare_capability(&mut Failed).is_err());
}

#[test]
fn prepare_reaches_a_separate_process_over_the_child_pipe() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    super::write_prepare_capability(&mut input).unwrap();
    drop(input);
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let message: SessionChildEnvelope<SessionChildCommit> = serde_json::from_str(&line).unwrap();
    assert_eq!(message.version, SESSION_CHILD_PROTOCOL_VERSION);
    assert_eq!(message.message, SessionChildCommit::PrepareCapability);
    assert!(child.wait().unwrap().success());
}
