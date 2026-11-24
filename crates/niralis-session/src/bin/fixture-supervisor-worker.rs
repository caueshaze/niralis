#[path = "fixture-supervisor-worker/precommit_barrier.rs"]
mod fixture_precommit_barrier;
use niralis_session::{
    read_control_request, read_envelope, write_control_request, write_envelope, LogindSessionId,
    PayloadScopeIdentity, StartedSession, TerminalVtCleanupResult, VtCleanupSnapshot,
    WorkerControlRequest, WorkerEnvelope, WorkerPamSessionRequest, WorkerRequest, WorkerResponse,
    WORKER_CONTROL_PROTOCOL_VERSION,
};
use std::io::{BufWriter, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Stdio};

fn main() {
    if run().is_err() {
        std::process::exit(1);
    }
}

fn run() -> Result<(), ()> {
    if std::env::var_os("NIRALIS_FIXTURE_WORKER_IGNORE_SIGTERM").is_some() {
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }
    let request: WorkerEnvelope<WorkerRequest> =
        read_envelope(&mut std::io::stdin().lock()).map_err(|_| fail("request"))?;
    let WorkerRequest::PamSession(WorkerPamSessionRequest {
        request,
        control_path,
        worker_id,
        transaction,
        ..
    }) = request.message
    else {
        return Err(());
    };
    fixture_precommit_barrier::wait()?;
    let listener = UnixListener::bind(&*control_path).map_err(|_| fail("control-bind"))?;
    let mut leader = spawn_payload().map_err(|_| fail("leader-spawn"))?;
    let mut remaining_member = spawn_payload().map_err(|_| fail("member-spawn"))?;
    let logind_session_id =
        LogindSessionId::new("fixture-c1".to_owned()).ok_or_else(|| fail("logind-id"))?;
    let identity = PayloadScopeIdentity {
        unit_name: "niralis-payload-0123456789abcdef0123456789abcdef.scope".to_owned(),
        invocation_id: "0123456789abcdef0123456789abcdef".to_owned(),
        expected_uid: 1000,
        logind_session_id: logind_session_id.clone(),
    };
    let mut stdout = BufWriter::new(std::io::stdout().lock());
    write_envelope(
        &mut stdout,
        WorkerResponse::Preparing {
            worker_id: worker_id.clone(),
            transaction: {
                let mut value = (*transaction).clone();
                value.stage = "preparing".into();
                value
            },
        },
    )
    .map_err(|_| fail("preparing"))?;
    write_envelope(
        &mut stdout,
        WorkerResponse::PayloadScopePrepared {
            worker_id: worker_id.clone(),
            transaction: {
                let mut value = (*transaction).clone();
                value.stage = "scope_prepared".into();
                value
            },
            expected_worker_pid: std::process::id(),
            session_pid: leader.id(),
            registration_nonce: identity.invocation_id.clone(),
            scope_identity: identity.clone(),
        },
    )
    .map_err(|_| fail("prepared"))?;
    stdout.flush().map_err(|_| fail("prepared-flush"))?;
    let mut report =
        report_processes(leader.id(), remaining_member.id()).map_err(|_| fail("report"))?;
    let mut supervisor = unsafe { UnixStream::from_raw_fd(3) };
    let ack = read_control_request(&mut supervisor).map_err(|_| fail("ack-read"))?;
    if ack.version != WORKER_CONTROL_PROTOCOL_VERSION
        || !matches!(
            ack.message,
            WorkerControlRequest::PayloadScopeRegistered {
                worker_id: ref ack_worker_id,
                expected_worker_pid,
                ..
            } if ack_worker_id == &worker_id && expected_worker_pid == std::process::id()
        )
    {
        fail("ack-invalid");
        return Err(());
    }
    writeln!(report, "ack").map_err(|_| fail("ack-report"))?;
    if std::env::var_os("NIRALIS_SUPERVISOR_FIXTURE_POST_ACK_BARRIER").is_some() {
        let mut release = [0u8; 1];
        report
            .read_exact(&mut release)
            .map_err(|_| fail("post-ack-release"))?;
    }
    write_envelope(
        &mut stdout,
        WorkerResponse::Started {
            session: StartedSession {
                username: request.username,
                session: request.session,
            },
            session_pid: leader.id(),
            session_pgid: leader.id(),
            fixture_version: 2,
            worker_id: worker_id.clone(),
            logind_session_id,
            transaction: {
                let mut value = *transaction;
                value.stage = "started".into();
                value
            },
        },
    )
    .map_err(|_| fail("started"))?;
    stdout.flush().map_err(|_| fail("started-flush"))?;
    loop {
        let (mut control, _) = listener.accept().map_err(|_| fail("control-accept"))?;
        let request = read_control_request(&mut control).map_err(|_| fail("terminate-read"))?;
        if request.version == WORKER_CONTROL_PROTOCOL_VERSION
            && matches!(
                request.message,
                WorkerControlRequest::Terminate {
                    worker_id: ref requested_worker_id,
                    expected_worker_pid,
                    ..
                } if requested_worker_id == &worker_id
                    && expected_worker_pid == std::process::id()
            )
        {
            terminate(&mut leader);
            terminate(&mut remaining_member);
            prepare_terminal_handoff(&mut supervisor, &worker_id, &identity)?;
            return Ok(());
        }
    }
}

fn prepare_terminal_handoff(
    supervisor: &mut UnixStream,
    worker_id: &str,
    identity: &PayloadScopeIdentity,
) -> Result<(), ()> {
    write_control_request(
        supervisor,
        WorkerControlRequest::TerminalVtCleanupIntent {
            worker_id: worker_id.to_owned(),
            expected_worker_pid: std::process::id(),
            registration_nonce: identity.invocation_id.clone(),
            scope_identity: identity.clone(),
        },
    )
    .map_err(|_| fail("vt-intent-write"))?;
    let acknowledged = read_control_request(supervisor).map_err(|_| fail("vt-intent-ack"))?;
    let attempt_id = match acknowledged.message {
        WorkerControlRequest::TerminalVtCleanupIntentAcknowledged {
            worker_id: acknowledged_worker,
            expected_worker_pid,
            registration_nonce,
            attempt_id,
        } if acknowledged.version == WORKER_CONTROL_PROTOCOL_VERSION
            && acknowledged_worker == worker_id
            && expected_worker_pid == std::process::id()
            && registration_nonce == identity.invocation_id =>
        {
            attempt_id
        }
        _ => {
            fail("vt-intent-invalid");
            return Err(());
        }
    };
    write_control_request(
        supervisor,
        WorkerControlRequest::TerminalVtCleanupResult {
            worker_id: worker_id.to_owned(),
            expected_worker_pid: std::process::id(),
            registration_nonce: identity.invocation_id.clone(),
            attempt_id,
            result: TerminalVtCleanupResult::Prepared {
                snapshot: VtCleanupSnapshot {
                    target_vt: 2,
                    previous_vt: 1,
                    before_close: Default::default(),
                    target_closed_at_boottime_ns: 1,
                    captured_at_boottime_ns: 1,
                    active_vt: 1,
                    state_mask: 1,
                    target_is_foreground: false,
                    target_in_use: Some(false),
                    inspection_failures: Vec::new(),
                },
            },
        },
    )
    .map_err(|_| fail("vt-result-write"))?;
    let acknowledged = read_control_request(supervisor).map_err(|_| fail("vt-result-ack"))?;
    if acknowledged.version != WORKER_CONTROL_PROTOCOL_VERSION
        || !matches!(
            acknowledged.message,
            WorkerControlRequest::TerminalVtCleanupResultAcknowledged {
                worker_id: ref acknowledged_worker,
                expected_worker_pid,
                registration_nonce: ref acknowledged_nonce,
                attempt_id: acknowledged_attempt,
            } if acknowledged_worker == worker_id
                && expected_worker_pid == std::process::id()
                && acknowledged_nonce == &identity.invocation_id
                && acknowledged_attempt == attempt_id
        )
    {
        fail("vt-result-invalid");
        return Err(());
    }
    Ok(())
}

fn fail(stage: &str) {
    eprintln!("fixture-worker failure stage={stage}");
}

fn spawn_payload() -> Result<Child, ()> {
    Command::new("/bin/sleep")
        .arg("3600")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())
}

fn report_processes(leader: u32, member: u32) -> Result<UnixStream, ()> {
    let path = std::env::var_os("NIRALIS_SUPERVISOR_FIXTURE_SOCKET").ok_or(())?;
    let mut stream = UnixStream::connect(path).map_err(|_| ())?;
    writeln!(stream, "{} {leader} {member}", std::process::id()).map_err(|_| ())?;
    Ok(stream)
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
