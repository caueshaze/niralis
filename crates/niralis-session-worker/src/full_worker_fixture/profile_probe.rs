struct ProfileProbePending {
    state: Arc<FixtureState>,
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    status_read: Option<OwnedFd>,
    report: SessionChildReport,
    pidfd: Option<OwnedFd>,
    completed: bool,
    prepare_sent: bool,
}

fn spawn_profile_probe_child(
    expectation: SessionChildExpectation,
    state: Arc<FixtureState>,
) -> Result<Box<dyn PendingExecHandoff>, SessionChildError> {
    use std::io::Seek;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let runtime = &expectation.runtime;
    let probe = runtime
        .probe_path
        .to_path_buf()
        .map_err(|_| SessionChildError::InvalidPath)?;
    let handoff = crate::session_child::SessionProbeHandoff {
        version: crate::session_child::SESSION_EXEC_PROBE_VERSION,
        probe_rendezvous: runtime.probe_rendezvous.clone(),
        expected_verity: runtime.expected_verity,
        capability_binding: runtime.probe_rendezvous.as_ref().map(|r| r.binding),
        capability_launcher_pid: runtime.probe_rendezvous.as_ref().map(|r| r.launcher_pid),
        capability_address: runtime.probe_rendezvous.as_ref().map(|r| r.address.clone()),
        exec_plan: runtime.exec_plan.clone(),
        environment: runtime.environment.clone(),
        selinux_exec_context: runtime.selinux_exec_context.clone(),
    };
    let payload = serde_json::to_vec(&handoff).map_err(|_| SessionChildError::IoFailed)?;
    let name = std::ffi::CString::new("niralis-probe-handoff").unwrap();
    let memfd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC) };
    if memfd < 0 {
        return Err(SessionChildError::IoFailed);
    }
    let mut handoff_file = unsafe { std::fs::File::from_raw_fd(memfd) };
    handoff_file.write_all(&payload).map_err(|_| SessionChildError::IoFailed)?;
    handoff_file.rewind().map_err(|_| SessionChildError::IoFailed)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(handoff_file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(SessionChildError::IoFailed);
    }
    let (status_read, status_write) = pipe()?;
    let handoff_above_10 = unsafe { libc::fcntl(handoff_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    let status_above_10 = unsafe { libc::fcntl(status_write.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if handoff_above_10 < 0 || status_above_10 < 0 {
        return Err(SessionChildError::IoFailed);
    }
    let _handoff_keep = unsafe { OwnedFd::from_raw_fd(handoff_above_10) };
    let _status_keep = unsafe { OwnedFd::from_raw_fd(status_above_10) };
    let handoff_raw = handoff_above_10;
    let status_raw = status_above_10;
    let mut command = Command::new(probe);
    command
        .arg(&expectation.canonical_username)
        .arg(&expectation.session_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .env_clear()
        .env("NIRALIS_I1C_FIXTURE_ALLOW_PROBE_CAPABILITY", "1")
        .env("HOME", std::ffi::OsStr::from_bytes(&runtime.home.bytes))
        .env("USER", &expectation.canonical_username)
        .env("LOGNAME", &expectation.canonical_username)
        .env("SHELL", std::ffi::OsStr::from_bytes(&runtime.shell.bytes))
        .env("PATH", crate::session_child::DEFAULT_SESSION_PATH)
        .env("XDG_SESSION_TYPE", &runtime.session_type)
        .env("XDG_SESSION_CLASS", &runtime.session_class)
        .env("XDG_SESSION_DESKTOP", &runtime.session_desktop)
        .env("XDG_SESSION_ID", &runtime.session_id)
        .env("XDG_RUNTIME_DIR", std::ffi::OsStr::from_bytes(&runtime.runtime_dir.bytes))
        .env("XDG_SEAT", &runtime.seat)
        .env("XDG_VTNR", runtime.vtnr.to_string());
    if let Some(marker) = std::env::var_os("NIRALIS_TEST_HOLD_RECEIVED_CAPABILITY") {
        command.env("NIRALIS_TEST_HOLD_RECEIVED_CAPABILITY", marker);
    }
    if let Some(bus) = runtime.dbus_session_bus_address.as_deref() {
        command.env("DBUS_SESSION_BUS_ADDRESS", bus);
    }
    unsafe {
        command.pre_exec(move || {
            #[repr(C)]
            struct CapHeader { version: u32, pid: i32 }
            #[repr(C)]
            #[derive(Default)]
            struct CapData { effective: u32, permitted: u32, inheritable: u32 }
            let mut hdr = CapHeader { version: 0x2008_0522, pid: 0 };
            let data = [CapData::default(), CapData::default()];
            let _ = libc::syscall(libc::SYS_capset, &mut hdr, data.as_ptr());
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::setsid();
            if libc::dup2(handoff_raw, 5) < 0 || libc::fcntl(5, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(status_raw, 4) < 0 || libc::fcntl(4, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| SessionChildError::SpawnFailed)?;
    drop(handoff_file);
    drop(status_write);
    let stdin = child.stdin.take().ok_or(SessionChildError::IoFailed)?;
    let stdout = child.stdout.take().ok_or(SessionChildError::IoFailed)?;
    let mut line = String::new();
    let mut reader = BufReader::new(stdout);
    reader.read_line(&mut line).map_err(|_| SessionChildError::IoFailed)?;
    let env: crate::session_child::SessionChildEnvelope<crate::session_child::SessionChildResponse> =
        serde_json::from_str(line.trim_end_matches(['\r', '\n'])).map_err(|_| SessionChildError::ProtocolFailed)?;
    let crate::session_child::SessionChildResponse::Ready {
        canonical_username,
        session_id,
        child_pid,
        applied_credentials,
        credential_proof,
        isolation_proof,
        process_identity,
        runtime_environment,
        exec_probe_version,
        terminal_proof,
    } = env.message
    else {
        return Err(SessionChildError::ProtocolFailed);
    };
    let pid = child.id();
    let terminal_proof = (*terminal_proof).or_else(|| {
        expectation.terminal.map(|t| crate::session_child::SessionChildTerminalProof {
            seat: t.seat,
            vtnr: t.vtnr,
            fd: t.fd,
            device_major: t.device_major,
            device_minor: t.device_minor,
            controlling_sid: pid,
            foreground_pgid: pid,
        })
    });
    let report = SessionChildReport {
        canonical_username,
        session_id,
        child_pid,
        applied_credentials: AppliedCredentials {
            uid: applied_credentials.uid,
            gid: applied_credentials.gid,
            supplementary_gids: applied_credentials.supplementary_gids,
        },
        credential_proof,
        isolation_proof: PostDropIsolationProof {
            capabilities: CapabilityState {
                effective: isolation_proof.effective_capabilities,
                permitted: isolation_proof.permitted_capabilities,
                inheritable: isolation_proof.inheritable_capabilities,
                ambient: isolation_proof.ambient_capabilities,
                bounding: isolation_proof.bounding_capabilities,
                cap_last_cap: isolation_proof.cap_last_cap,
            },
            securebits: isolation_proof.securebits,
            no_new_privs: isolation_proof.no_new_privs,
            open_fds: isolation_proof.open_fds,
        },
        process_identity: crate::session_child::ProcessIdentityProof {
            pid: process_identity.pid,
            sid: process_identity.sid,
            pgid: process_identity.pgid,
        },
        runtime_environment: crate::session_child::RuntimeEnvironmentProof {
            home: runtime_environment.home,
            user: runtime_environment.user,
            logname: runtime_environment.logname,
            shell: runtime_environment.shell,
            path: runtime_environment.path,
            session_type: runtime_environment.session_type,
            session_class: runtime_environment.session_class,
            session_desktop: runtime_environment.session_desktop,
            session_id: runtime_environment.session_id,
            runtime_dir: runtime_environment.runtime_dir,
            seat: runtime_environment.seat,
            vtnr: runtime_environment.vtnr,
            dbus_session_bus_address: runtime_environment.dbus_session_bus_address,
            imported_locale: runtime_environment.imported_locale,
            forbidden_variables_present: runtime_environment.forbidden_variables_present,
            user_bus_connected: runtime_environment.user_bus_connected,
            cwd: runtime_environment.cwd,
            exec_plan: runtime_environment.exec_plan,
        },
        exec_probe_version,
        terminal_proof,
    };
    let pidfd = open_pidfd(pid)?;
    *state.pid.lock().map_err(|_| SessionChildError::IoFailed)? = Some(pid);
    emit_fixture_event(&format!("LeaderPid:{pid}"));
    emit_fixture_event("PendingExecHandoffReady");
    Ok(Box::new(ProfileProbePending {
        state,
        child,
        stdin: Some(stdin),
        status_read: Some(status_read),
        report,
        pidfd: Some(pidfd),
        completed: false,
        prepare_sent: false,
    }))
}

include!("profile_probe_lifecycle.rs");
