impl SessionLauncher for WorkerSessionLauncher {
    fn observe_seat(&self, seat: &str) -> crate::SeatObservation { WorkerSessionLauncher::observe_seat(self, seat) }
    fn startup_capture_state(&self) -> Result<niralis_discovery::ProfileCaptureStartupState, SessionError> { WorkerSessionLauncher::startup_capture_state(self) }
    fn begin_login(
        &self,
        request: crate::UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        _factory: &dyn crate::LoginBackendFactory,
    ) -> Result<crate::LoginStartOutcome, crate::SessionError> {
        self.begin_login_with_conversation(request, secret, _factory, None)
    }

    fn begin_login_with_cancel(
        &self,
        request: crate::UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        factory: &dyn crate::LoginBackendFactory,
        cancel: crate::AttemptCancelState,
    ) -> Result<crate::LoginStartOutcome, crate::SessionError> {
        self.begin_login_with_conversation_and_cancel(request, secret, factory, None, cancel)
    }
}

impl WorkerSessionLauncher {
    pub fn begin_login_with_conversation(
        &self,
        request: crate::UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        _factory: &dyn crate::LoginBackendFactory,
        conversation: Option<std::sync::Arc<dyn crate::PamConversationTransport>>,
    ) -> Result<crate::LoginStartOutcome, crate::SessionError> {
        request.validate()?;
        let connection = request.connection.clone();
        let attempt_id = request.attempt_id;
        let plan = request
            .launch_plan
            .ok_or(crate::SessionError::WorkerProtocolFailed)?;
        self.start_pam_session_with_conversation_and_cancel(
            crate::SessionRequest {
                username: request.username,
                session: request.session,
            },
            plan,
            request.expected_launch_mode,
            request.pam_service.unwrap_or_else(|| "niralis".to_owned()),
            secret.into(),
            connection,
            conversation,
            attempt_id,
            None,
        )
    }
}

impl WorkerSessionLauncher {
    /// Test-only helper for the mock `PrepareSession` worker path. Production
    /// login must flow through `begin_login`.
    pub fn start_prepared_session_for_test(
        &self,
        request: SessionRequest,
    ) -> Result<StartedSession, SessionError> {
        self.start_worker(
            WorkerRequest::PrepareSession {
                request: request.clone(),
            },
            expected_started_session(&request),
            true,
        )
        .map(|(session, _)| session)
    }
}

fn expected_started_session(request: &SessionRequest) -> StartedSession {
    StartedSession {
        username: request.username.clone(),
        session: request.session.clone(),
    }
}

fn create_control_endpoint() -> Result<(TempDir, PathBuf, String), SessionError> {
    create_control_endpoint_at(
        Path::new("/run/niralis/worker-control"),
        cfg!(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        )),
    )
}

fn create_control_endpoint_at(
    root: &Path,
    fixture_fallback: bool,
) -> Result<(TempDir, PathBuf, String), SessionError> {
    let directory = if prepare_control_root(root).is_ok() {
        Builder::new()
            .prefix("worker-")
            .tempdir_in(root)
            .map_err(|_| SessionError::WorkerIoFailed)?
    } else if fixture_fallback {
        Builder::new()
            .prefix("niralis-worker-control-")
            .tempdir()
            .map_err(|_| SessionError::WorkerIoFailed)?
    } else {
        return Err(SessionError::WorkerIoFailed);
    };
    let worker_id = directory
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(SessionError::WorkerIoFailed)?
        .to_owned();
    let path = directory.path().join("control.sock");
    Ok((directory, path, worker_id))
}

fn prepare_control_root(root: &Path) -> Result<(), SessionError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if root != Path::new("/run/niralis/worker-control") {
        return Err(SessionError::WorkerIoFailed);
    }
    let run_fd = unsafe {
        libc::open(
            c"/run".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if run_fd < 0 {
        return Err(SessionError::WorkerIoFailed);
    }
    let run = fs::File::from(unsafe { OwnedFd::from_raw_fd(run_fd) });
    let run_meta = run.metadata().map_err(|_| SessionError::WorkerIoFailed)?;
    if !run_meta.is_dir()
        || run_meta.uid() != 0
        || run_meta.gid() != 0
        || run_meta.mode() & 0o022 != 0
    {
        return Err(SessionError::WorkerIoFailed);
    }
    let parent_fd = unsafe {
        libc::openat(
            run.as_raw_fd(),
            c"niralis".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_fd < 0 {
        return Err(SessionError::WorkerIoFailed);
    }
    let parent = fs::File::from(unsafe { OwnedFd::from_raw_fd(parent_fd) });
    let parent_meta = parent
        .metadata()
        .map_err(|_| SessionError::WorkerIoFailed)?;
    if !parent_meta.is_dir() || parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0 {
        return Err(SessionError::WorkerIoFailed);
    }
    let mut fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c"worker-control".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
        if unsafe { libc::mkdirat(parent.as_raw_fd(), c"worker-control".as_ptr(), 0o700) } < 0 {
            return Err(SessionError::WorkerIoFailed);
        }
        fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c"worker-control".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
    }
    if fd < 0 {
        return Err(SessionError::WorkerIoFailed);
    }
    let child = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let metadata = child.metadata().map_err(|_| SessionError::WorkerIoFailed)?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o077 != 0
    {
        return Err(SessionError::WorkerIoFailed);
    }
    Ok(())
}

fn install_control_request(request: &mut WorkerRequest, path: PathBuf, worker_id: String) {
    if let WorkerRequest::PamSession(request) = request {
        *request.control_path = path;
        request.worker_id = worker_id;
        request.launcher_pid = std::process::id();
    }
}

fn map_response(
    response: WorkerEnvelope<WorkerResponse>,
    status: ExitStatus,
    expected: StartedSession,
) -> Result<StartedSession, SessionError> {
    if response.version != crate::WORKER_PROTOCOL_VERSION {
        return Err(SessionError::WorkerProtocolFailed);
    }

    match response.message {
        WorkerResponse::Started { .. } => Err(SessionError::WorkerProtocolFailed),
        WorkerResponse::Ready { session } if status.success() && session == expected => Ok(session),
        WorkerResponse::Ready { .. } => Err(SessionError::WorkerProtocolFailed),
        WorkerResponse::AuthenticationFailed if !status.success() => {
            Err(SessionError::AuthenticationFailed)
        }
        WorkerResponse::SessionFailed { code } if !status.success() => {
            debug!(
                ?code,
                "session worker reported authenticated session failure"
            );
            Err(SessionError::AuthenticatedSessionFailed)
        }
        WorkerResponse::Rejected { code } if !status.success() => {
            debug!(?code, "session worker rejected request");
            Err(SessionError::WorkerRejected)
        }
        _ => Err(SessionError::WorkerProtocolFailed),
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;

    #[test]
    fn rejected_control_root_fails_closed_without_fixture_fallback() {
        assert!(matches!(
            create_control_endpoint_at(Path::new("/invalid-root"), false),
            Err(SessionError::WorkerIoFailed)
        ));
        assert!(create_control_endpoint_at(Path::new("/invalid-root"), true).is_ok());
    }

    #[test]
    fn expired_runtime_id_cannot_match_a_future_lifecycle() {
        let expired = RuntimeSessionId::new("runtime-a".to_owned());
        let future = RuntimeSessionId::new("runtime-b".to_owned());
        assert_ne!(expired, future);
    }
}
