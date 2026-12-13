const CANCEL_WORKER_ENV: &str = "NIRALIS_TEST_CANCEL_WORKER";
const CANCEL_SOCKET_ENV: &str = "NIRALIS_TEST_CANCEL_SOCKET";
const CANCEL_SCENARIO_ENV: &str = "NIRALIS_TEST_CANCEL_SCENARIO";
const CANCEL_PID_FILE_ENV: &str = "NIRALIS_TEST_CANCEL_PID_FILE";

fn create_cancel_worker_script(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let script = dir.join("cancel-fixture-worker.sh");
    let body = format!(
        "#!/bin/sh\nexec 4>&1 1>/dev/null\nexec \"{}\" --exact \"launcher::launcher_cancellation_tests::cancel_worker_fixture_entrypoint\" --nocapture\n",
        exe.display()
    );
    fs::write(&script, body).expect("write cancel worker script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod worker script");
    script
}

#[test]
fn cancel_worker_fixture_entrypoint() {
    if std::env::var_os(CANCEL_WORKER_ENV).is_none() {
        return;
    }
    let pid = std::process::id();
    if let Some(pid_file) = std::env::var_os(CANCEL_PID_FILE_ENV) {
        let _ = fs::write(pid_file, pid.to_string());
    }
    let scenario = std::env::var(CANCEL_SCENARIO_ENV).unwrap_or_default();
    let sock_path = std::env::var_os(CANCEL_SOCKET_ENV).expect("cancel socket");
    let mut ctl = UnixStream::connect(sock_path).expect("connect cancel socket");
    let mut stdout = File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(4) });
    let sup_fd: i32 = std::env::var(crate::WORKER_SUPERVISOR_FD_ENV)
        .expect("supervisor fd")
        .parse()
        .expect("numeric fd");
    let mut sup = unsafe { UnixStream::from_raw_fd(sup_fd) };
    let env = crate::read_envelope::<crate::WorkerRequest, _>(&mut io::stdin().lock())
        .unwrap_or_else(|_| std::process::exit(1));
    let crate::WorkerRequest::PamSession(pam_req) = env.message else {
        std::process::exit(1);
    };
    if scenario == "divergent_version" {
        let mut tx = *pam_req.transaction.clone();
        tx.stage = "preparing".into();
        let envelope = crate::WorkerEnvelope {
            version: crate::WORKER_PROTOCOL_VERSION + 1,
            message: crate::WorkerResponse::Preparing {
                worker_id: pam_req.worker_id.clone(),
                transaction: tx,
            },
        };
        let payload = serde_json::to_vec(&envelope).expect("divergent envelope");
        stdout
            .write_all(&payload)
            .expect("divergent envelope fully written");
        stdout.write_all(b"\n").expect("divergent newline written");
        stdout.flush().expect("divergent envelope flushed");
        let _ = writeln!(ctl, "divergent_sent {pid}");
        std::process::exit(0);
    }

    let mut tx = *pam_req.transaction.clone();
    tx.stage = "preparing".into();
    let _ = crate::write_envelope(
        &mut stdout,
        crate::WorkerResponse::Preparing {
            worker_id: pam_req.worker_id.clone(),
            transaction: tx,
        },
    );
    let _ = stdout.flush();

    if scenario == "pam_hang" {
        let mut ptx = *pam_req.transaction.clone();
        ptx.stage = "reserved".into();
        let conn = pam_req.connection.expect("connection");
        let prompt = niralis_protocol::PamPromptEnvelope {
            protocol_version: niralis_protocol::GREETER_PROTOCOL_VERSION,
            message_type: "pam_prompt".into(),
            connection_id: niralis_protocol::GreeterConnectionId::new_for_wire(conn.connection_id),
            connection_epoch: conn.connection_epoch,
            seat: niralis_protocol::SeatId::new_for_wire(conn.seat),
            request_id: niralis_protocol::RequestId(conn.request_id),
            transaction_id: ptx.transaction_id.clone(),
            conversation_id: niralis_protocol::PamConversationId::new_for_wire(format!(
                "pam-{}",
                pam_req.worker_id
            )),
            prompt_id: niralis_protocol::PamPromptId(1),
            sequence: 1,
            style: niralis_protocol::PamMessageStyle::PromptEchoOff,
            payload_len: 8,
            message: "Password".into(),
        };
        let _ = crate::write_envelope(
            &mut stdout,
            crate::WorkerResponse::PamPrompt {
                worker_id: pam_req.worker_id,
                expected_worker_pid: pid,
                transaction: ptx,
                prompt,
            },
        );
        let _ = stdout.flush();
        let _ = writeln!(ctl, "pam_prompt_sent {pid}");
        let _ = crate::read_control_request(&mut sup);
        std::process::exit(0);
    }

    let mut stx = *pam_req.transaction.clone();
    stx.stage = "scope_prepared".into();
    let scope = crate::PayloadScopeIdentity {
        unit_name: format!("niralis-payload-{pid}.scope"),
        invocation_id: "0123456789abcdef0123456789abcdef".into(),
        expected_uid: 1000,
        logind_session_id: crate::LogindSessionId::new("c1".into()).unwrap(),
    };
    let _ = crate::write_envelope(
        &mut stdout,
        crate::WorkerResponse::PayloadScopePrepared {
            worker_id: pam_req.worker_id.clone(),
            transaction: stx,
            expected_worker_pid: pid,
            session_pid: pid,
            registration_nonce: "reg-nonce-1".into(),
            scope_identity: scope,
        },
    );
    let _ = stdout.flush();
    let reg = crate::read_control_request(&mut sup).expect("PayloadScopeRegistered");
    assert!(matches!(
        reg.message,
        crate::WorkerControlRequest::PayloadScopeRegistered { .. }
    ));

    if scenario == "payload_started_hold"
        || scenario == "complete_normal"
        || scenario == "started_session_mismatch"
    {
        let mut started_tx = *pam_req.transaction;
        started_tx.stage = "started".into();
        let started_session = if scenario == "started_session_mismatch" {
            StartedSession {
                username: pam_req.request.username.clone(),
                session: SessionInfo {
                    id: "other".into(),
                    name: "Other".into(),
                    kind: pam_req.request.session.kind,
                },
            }
        } else {
            StartedSession {
                username: pam_req.request.username,
                session: pam_req.request.session,
            }
        };
        let _ = crate::write_envelope(
            &mut stdout,
            crate::WorkerResponse::Started {
                session: started_session,
                session_pid: pid,
                session_pgid: pid,
                fixture_version: 3,
                worker_id: pam_req.worker_id,
                logind_session_id: crate::LogindSessionId::new("c1".into()).unwrap(),
                transaction: started_tx,
            },
        );
        let _ = stdout.flush();
        let _ = writeln!(ctl, "started_sent {pid}");
    } else {
        let _ = writeln!(ctl, "scope_registered {pid}");
    }
    let _ = crate::read_control_request(&mut sup);
    std::process::exit(0);
}
