pub fn run_worker_process_with_dependencies<
    R: Read,
    W: Write,
    F: WorkerAuthenticatorFactory,
    I: UnixIdentityResolver,
    G: SupplementaryGroupsResolver,
    C: SessionChildRunnerFactory,
    L: LogindSessionResolver,
>(
    reader: &mut R,
    writer: &mut W,
    dependencies: WorkerDependencies<'_, F, I, G, C, L>,
) -> Result<(), SessionError> {
    let envelope = match read_envelope::<WorkerRequest, _>(reader) {
        Ok(envelope) => envelope,
        Err(SessionError::WorkerProtocolFailed) => {
            debug!("worker rejected invalid request");
            write_rejection(writer, WorkerErrorCode::InvalidRequest)?;
            return Err(SessionError::WorkerRejected);
        }
        Err(_) => {
            debug!("worker failed while reading request");
            write_rejection(writer, WorkerErrorCode::InternalError)?;
            return Err(SessionError::WorkerRejected);
        }
    };
    if envelope.version != niralis_session::WORKER_PROTOCOL_VERSION {
        info!("worker rejected unsupported protocol version");
        write_rejection(writer, WorkerErrorCode::UnsupportedVersion)?;
        return Err(SessionError::WorkerRejected);
    }
    emit_fixture_event("RequestAccepted");

    match envelope.message {
        WorkerRequest::PrepareSession { request } => {
            info!(username = %request.username, session = %request.session.id, "worker prepared mock session");
            write_envelope(
                writer,
                WorkerResponse::Ready {
                    session: StartedSession {
                        username: request.username,
                        session: request.session,
                    },
                },
            )
        }
        WorkerRequest::PamSession(request) => {
            // The launcher retains executable ownership; the worker never
            // accepts a profile capability on the former diagnostic channel.
            #[cfg(feature = "worker-test-fixtures")]
            let allow_fixture_profile =
                std::env::var_os("NIRALIS_I1C_FIXTURE_ALLOW_PROBE_CAPABILITY")
                    .is_some_and(|v| v == "1");
            #[cfg(not(feature = "worker-test-fixtures"))]
            let allow_fixture_profile = false;
            if request.expected_launch_mode == niralis_session::SessionExecPlanMode::TrustedProfile
                && !allow_fixture_profile
                && (request.probe_rendezvous.is_none()
                    || request.expected_verity.is_none()
                    || request.control_path.as_os_str().is_empty())
            {
                write_envelope(
                    writer,
                    WorkerResponse::SessionFailed {
                        code: WorkerSessionFailureCode::LaunchSpecMalformed,
                    },
                )?;
                return Err(SessionError::AuthenticatedSessionFailed);
            }
            // Traditional sessions must never receive profile rendezvous data.
            if request.expected_launch_mode == niralis_session::SessionExecPlanMode::Traditional
                && (request.probe_rendezvous.is_some() || request.expected_verity.is_some())
            {
                write_rejection(writer, WorkerErrorCode::InvalidRequest)?;
                return Err(SessionError::WorkerRejected);
            }
            let niralis_session::WorkerPamSessionRequest {
                request,
                probe_rendezvous,
                expected_verity,
                launch_plan,
                expected_launch_mode,
                pam_service,
                password,
                session_child_path,
                session_probe_path,
                control_path,
                worker_id,
                launcher_pid,
                transaction: login_identity,
                connection,
            } = request;
            let control_path = *control_path;
            if !control_path.as_os_str().is_empty()
                && !supervisor_peer_matches(internal_control_peer_uid(), launcher_pid)
            {
                warn!("dedicated supervisor channel peer validation failed");
                write_rejection(writer, WorkerErrorCode::InvalidRequest)?;
                return Err(SessionError::WorkerRejected);
            }
            if !control_path.as_os_str().is_empty() {
                write_envelope(
                    writer,
                    WorkerResponse::Preparing {
                        worker_id: worker_id.clone(),
                        transaction: {
                            let mut identity = (*login_identity).clone();
                            identity.stage = "preparing".to_owned();
                            identity
                        },
                    },
                )?;
            }
            run_pam_session(
                writer,
                PamSessionLaunch {
                    factory: dependencies.authenticator_factory,
                    identity_resolver: dependencies.identity_resolver,
                    supplementary_groups_resolver: dependencies.supplementary_groups_resolver,
                    session_child_runner_factory: dependencies.session_child_runner_factory,
                    logind_resolver: dependencies.logind_resolver,
                    request,
                    probe_rendezvous,
                    expected_verity,
                    connection,
                    pam_service,
                    password,
                    session_child_path: *session_child_path,
                    session_probe_path: *session_probe_path,
                    control_path,
                    worker_id,
                    launcher_pid,
                    virtual_terminal_allocator: dependencies.virtual_terminal_allocator,
                    runtime_dir_validator: dependencies.runtime_dir_validator,
                    selinux_context_manager: dependencies.selinux_context_manager,
                    payload_scope_manager: dependencies.payload_scope_manager,
                    launch_phase_gate: dependencies.launch_phase_gate,
                    launch_plan: *launch_plan,
                    expected_launch_mode,
                    login_identity: *login_identity,
                },
            )
        }
    }
}

include!("pam_session.rs");

fn valid_logind_identity(
    identity: &LogindSessionIdentity,
    uid: u32,
    expected_type: &str,
    desktop: &str,
    expected_seat: &str,
    expected_vtnr: u32,
) -> bool {
    identity.uid == uid
        && identity.session_type == expected_type
        && identity.class == "user"
        && identity
            .desktop
            .as_deref()
            .is_none_or(|value| value == desktop)
        && identity.seat.as_deref() == Some(expected_seat)
        && identity.vtnr == Some(expected_vtnr)
}

fn valid_terminal_proof(
    report: &crate::session_child::SessionChildReport,
    expected_seat: &str,
    expected_vtnr: u32,
) -> bool {
    report.terminal_proof.as_ref().is_some_and(|proof| {
        proof.seat == expected_seat
            && proof.vtnr == expected_vtnr
            && proof.fd == 3
            && proof.device_major == 4
            && proof.device_minor == expected_vtnr
            && proof.controlling_sid == report.process_identity.sid
            && proof.foreground_pgid == report.process_identity.pgid
    })
}

const SESSION_TERMINATION_GRACE: Duration = Duration::from_secs(5);
#[cfg(not(feature = "worker-test-fixtures"))]
const FORCED_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

fn pending_worker_signal() -> Result<Option<i32>, SessionError> {
    let fd = worker_signal_fd();
    if fd < 0 {
        return Ok(None);
    }
    crate::termination::read_signal_fd(fd).map_err(|_| SessionError::WorkerIoFailed)
}

fn bind_control_listener(path: &std::path::Path) -> Result<UnixListener, SessionError> {
    if !path.is_absolute() || path.exists() {
        return Err(SessionError::WorkerProtocolFailed);
    }
    let listener = UnixListener::bind(path).map_err(|_| SessionError::WorkerIoFailed)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| SessionError::WorkerIoFailed)?;
    Ok(listener)
}

fn wait_for_session(
    listener: Option<&UnixListener>,
    child_runner: &dyn crate::session_child::SessionChildRunner,
    worker_id: String,
    session_pid: u32,
    session_pgid: u32,
    authoritative_scope: &dyn crate::payload_scope::AuthoritativePayloadScope,
) -> Result<SessionWaitResult, SessionError> {
    wait_for_session_with_grace(
        SessionWaitContext {
            listener,
            child_runner,
            worker_id,
            session_pid,
            session_pgid,
            authoritative_scope,
            expected_control_uid: 0,
        },
        configured_session_termination_grace(),
    )
}
