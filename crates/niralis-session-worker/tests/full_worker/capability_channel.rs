#[test]
fn profile_worker_rejects_trusted_profile_without_worker_capability_fd() {
    use niralis_session::{
        LoginRequestBinding, SerializedFileIdentity, SessionPlanDigestAlgorithm,
        TrustedProfileExecContract, WorkerTransactionIdentity,
        TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
    };
    let conn = LoginRequestBinding {
        connection_id: "conn-1".into(),
        connection_epoch: 1,
        request_id: 1,
        seat: "seat0".into(),
    };
    let tx = WorkerTransactionIdentity {
        transaction_id: "tx-lifecycle-1".into(),
        admission_attempt_id: 9,
        lifecycle_id: "tx-lifecycle-1".into(),
        seat: "seat0".into(),
        seat_generation: 3,
        stage: "reserved".into(),
    };
    let file_id = |inode, size| SerializedFileIdentity {
        device: 1,
        inode,
        size,
        modified_ns: Some(1),
    };
    let mut plan = SessionExecPlan::trusted_profile(
        b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
        TrustedProfileExecContract {
            contract_version: TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
            authority_id: 99,
            catalog_generation: 1,
            session_id: 77,
            desktop_entry_identity: file_id(10, 128),
            desktop_entry_digest: [0x11; 32],
            profile_id: "niri-direct".into(),
            profile_version: 1,
            digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
            profile_path: b"/etc/niralis/profiles/niri.json".to_vec(),
            profile_identity: file_id(20, 256),
            profile_digest: [0x22; 32],
            executable: b"/usr/bin/niri".to_vec(),
            executable_identity: file_id(30, 4096),
            executable_digest: [0x33; 32],
            argv: vec![b"/usr/bin/niri".to_vec()],
            request_binding: conn.clone(),
            request_attempt_id: 77,
            pre_admission_seat_generation: 2,
            transaction: None,
        },
    );
    plan.bind_worker_transaction(&tx, Some(&conn)).unwrap();
    let request = niralis_session::WorkerPamSessionRequest { probe_rendezvous: None, expected_verity: None,
        request: SessionRequest {
            username: "fixture-user".into(),
            session: SessionInfo {
                id: "niri".into(),
                name: "Niri".into(),
                kind: SessionKind::Wayland,
            },
        },
        connection: Some(conn),
        launch_plan: Box::new(plan),
        expected_launch_mode: niralis_session::SessionExecPlanMode::TrustedProfile,
        pam_service: "fixture".into(),
        password: WorkerSecret::new("fixture".into()),
        session_child_path: Box::new("/child".into()),
        session_probe_path: Box::new("/probe".into()),
        control_path: Box::new("".into()),
        worker_id: "tx-lifecycle-1".into(),
        launcher_pid: std::process::id(),
        transaction: Box::new(tx),
    };
    let (parent_supervisor, child_supervisor) = UnixStream::pair().unwrap();
    let supervisor = duplicate_inherited_fd(child_supervisor.as_raw_fd());
    drop(child_supervisor);
    let supervisor_fd = supervisor.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fixture-full-worker"));
    command
        .arg("cooperative")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env(niralis_session::WORKER_SUPERVISOR_FD_ENV, "4");
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(supervisor_fd, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(supervisor);
    let mut stdin = child.stdin.take().unwrap();
    serde_json::to_writer(
        &mut stdin,
        &WorkerEnvelope {
            version: niralis_session::WORKER_PROTOCOL_VERSION,
            message: WorkerRequest::PamSession(request),
        },
    )
    .unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    drop(parent_supervisor);
    assert!(!output.status.success());
    let response: WorkerEnvelope<WorkerResponse> = serde_json::from_slice(&output.stdout).unwrap();
    assert!(matches!(
        response.message,
        WorkerResponse::SessionFailed { .. }
    ));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("PamOpened"));
}
