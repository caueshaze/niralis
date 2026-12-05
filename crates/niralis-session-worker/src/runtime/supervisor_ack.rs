fn peer_credentials(stream: &UnixStream) -> Option<libc::ucred> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    (result == 0).then_some(credentials)
}

/// Waits for the launcher to acknowledge a scope identity it has already
/// persisted. A3.1 calls this between PayloadScopePrepared and CommitExec.
#[cfg_attr(not(test), allow(dead_code))]
fn await_payload_scope_ack(
    worker: (&str, u32),
    registration_nonce: &str,
    transaction: &niralis_session::WorkerTransactionIdentity,
    scope_identity: &niralis_session::PayloadScopeIdentity,
    profile: bool,
    pending_handoff: &mut dyn crate::session_child::PendingExecHandoff,
    deadline: Instant,
) -> Result<(), SessionError> {
    let (worker_id, expected_worker_pid) = worker;
    let mut prepared = false;
    loop {
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .ok_or(SessionError::WorkerTimedOut)?;
    let signal_fd = worker_signal_fd();
    let supervisor_fd = supervisor_channel_fd();
    let mut pollfds = [
        libc::pollfd {
            fd: signal_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: supervisor_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let milliseconds = timeout.as_millis().min(i32::MAX as u128) as i32;
    let result = unsafe {
        libc::poll(
            pollfds.as_mut_ptr(),
            pollfds.len() as libc::nfds_t,
            milliseconds,
        )
    };
    if result == 0 {
        return Err(SessionError::WorkerTimedOut);
    }
    if result < 0 {
        return Err(SessionError::WorkerIoFailed);
    }
    if pollfds[0].revents & libc::POLLIN != 0 {
        if let Ok(Some(signal)) = crate::termination::read_signal_fd(signal_fd) {
            emit_fixture_launch_signal(signal);
        }
        return Err(SessionError::AuthenticatedSessionFailed);
    }
    let supervisor_events = pollfds[1].revents;
    if supervisor_events & libc::POLLIN != 0 {
        let mut stream = duplicate_supervisor_channel()?;
        match read_control_request(&mut stream) {
            Ok(envelope) if envelope.version == WORKER_CONTROL_PROTOCOL_VERSION => {
                match classify_scope_control(
                    envelope.message, worker_id, expected_worker_pid,
                    pending_handoff.report().child_pid, registration_nonce,
                    transaction, scope_identity, profile, prepared,
                )? {
                    ScopeControlStep::Prepare => {
                        pending_handoff.prepare_capability().map_err(|_| SessionError::WorkerIoFailed)?;
                        prepared = true;
                        continue;
                    }
                    ScopeControlStep::Ack => return Ok(()),
                }
            }
            Ok(_) => return Err(SessionError::WorkerProtocolFailed),
            Err(error)
                if supervisor_events & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0 =>
            {
                return Err(error)
            }
            Err(_) => {}
        }
    }
    if supervisor_events & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        emit_fixture_event("LaunchSupervisorDisconnected");
        warn!(stage = "ack", "dedicated supervisor channel disconnected");
        return Err(SessionError::AuthenticatedSessionFailed);
    }
    return Err(SessionError::WorkerIoFailed);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ScopeControlStep { Prepare, Ack }

#[allow(clippy::too_many_arguments)]
fn classify_scope_control(
    message: WorkerControlRequest, worker_id: &str, worker_pid: u32, probe_pid: u32,
    nonce: &str, transaction: &niralis_session::WorkerTransactionIdentity,
    scope: &niralis_session::PayloadScopeIdentity, profile: bool, prepared: bool,
) -> Result<ScopeControlStep, SessionError> {
    match message {
        WorkerControlRequest::PrepareProbeCapability {
            transaction: candidate, worker_id: wid, expected_worker_pid,
            expected_probe_pid, registration_nonce, scope_identity,
        } if profile && !prepared && wid == worker_id && expected_worker_pid == worker_pid
            && expected_probe_pid == probe_pid && registration_nonce == nonce
            && scope_identity == *scope
            && candidate.matches_worker(transaction, "prepare_probe_capability", 0)
            => Ok(ScopeControlStep::Prepare),
        WorkerControlRequest::PayloadScopeRegistered {
            transaction: candidate, worker_id: wid, expected_worker_pid, registration_nonce,
        } if wid == worker_id && expected_worker_pid == worker_pid && registration_nonce == nonce
            && candidate.matches_worker(transaction, "scope_registered", 1)
            && (!profile || prepared) => Ok(ScopeControlStep::Ack),
        _ => Err(SessionError::WorkerProtocolFailed),
    }
}
