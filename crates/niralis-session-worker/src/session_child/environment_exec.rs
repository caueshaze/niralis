struct ReadyResponsePayload {
    canonical_username: String,
    session_id: String,
    child_pid: u32,
    applied_credentials: SessionChildUnixCredentials,
    runtime_proof: PostDropIsolationProof,
    runtime: SessionChildRuntimeContext,
    terminal_proof: Option<SessionChildTerminalProof>,
}

fn write_ready_response(writer: &mut impl Write, payload: ReadyResponsePayload) -> i32 {
    let ReadyResponsePayload {
        canonical_username,
        session_id,
        child_pid,
        applied_credentials,
        runtime_proof,
        runtime,
        terminal_proof,
    } = payload;
    let runtime_environment = if child_pid == std::process::id() {
        match observed_runtime_environment(&runtime) {
            Ok(environment) => environment,
            Err(()) => return 1,
        }
    } else {
        match observed_synthetic_runtime_environment(&runtime) {
            Ok(environment) => environment,
            Err(()) => return 1,
        }
    };
    let response = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildResponse::Ready {
            canonical_username: canonical_username.clone(),
            session_id,
            child_pid,
            applied_credentials: applied_credentials.clone(),
            credential_proof: SessionChildCredentialProof {
                real_uid: applied_credentials.uid,
                effective_uid: applied_credentials.uid,
                saved_uid: applied_credentials.uid,
                real_gid: applied_credentials.gid,
                effective_gid: applied_credentials.gid,
                saved_gid: applied_credentials.gid,
                supplementary_gids: applied_credentials.supplementary_gids.clone(),
            },
            isolation_proof: Box::new(SessionChildIsolationProof::from(&runtime_proof)),
            process_identity: SessionProcessIdentityProof {
                pid: child_pid,
                sid: child_pid,
                pgid: child_pid,
            },
            runtime_environment: Box::new(runtime_environment),
            exec_probe_version: SESSION_EXEC_PROBE_VERSION,
            terminal_proof: Box::new(terminal_proof),
        },
    };
    if let Err(error) = serde_json::to_writer(&mut *writer, &response) {
        eprintln!("session child ready response failed stage=serialize error={error}");
        return 1;
    }
    if let Err(error) = writer.write_all(b"\n") {
        eprintln!(
            "session child ready response failed stage=write errno={:?} error={error}",
            error.raw_os_error()
        );
        return 1;
    }
    if let Err(error) = writer.flush() {
        eprintln!(
            "session child ready response failed stage=flush errno={:?} error={error}",
            error.raw_os_error()
        );
        return 1;
    }
    0
}

fn observed_runtime_environment(
    runtime: &SessionChildRuntimeContext,
) -> Result<SessionRuntimeEnvironmentProof, ()> {
    let observed_vars: Vec<(String, String)> = std::env::vars().collect();
    observed_runtime_environment_from_vars(runtime, &observed_vars)
}

fn observed_synthetic_runtime_environment(
    runtime: &SessionChildRuntimeContext,
) -> Result<SessionRuntimeEnvironmentProof, ()> {
    if !runtime.environment.is_complete() {
        return Err(());
    }
    observed_runtime_environment_from_vars(runtime, runtime.environment.entries())
}

fn observed_runtime_environment_from_vars(
    runtime: &SessionChildRuntimeContext,
    observed_vars: &[(String, String)],
) -> Result<SessionRuntimeEnvironmentProof, ()> {
    let value = |key: &str| {
        observed_vars
            .iter()
            .find_map(|(candidate, value)| (candidate == key).then(|| value.clone()))
            .ok_or(())
    };
    let session_desktop = value("XDG_SESSION_DESKTOP")?;
    if value("XDG_CURRENT_DESKTOP")? != session_desktop
        || value("DESKTOP_SESSION")? != session_desktop
    {
        return Err(());
    }
    let mut imported_locale: Vec<(String, String)> = observed_vars
        .iter()
        .filter(|(key, _)| key == "LANG" || key == "LANGUAGE" || key.starts_with("LC_"))
        .cloned()
        .collect();
    imported_locale.sort_by(|left, right| left.0.cmp(&right.0));
    let forbidden_variables_present = observed_vars
        .iter()
        .filter(|(key, _)| {
            !runtime
                .environment
                .entries()
                .iter()
                .any(|(allowed, _)| allowed == key)
        })
        .map(|(key, _)| key.clone())
        .collect();
    Ok(SessionRuntimeEnvironmentProof {
        home: SessionChildUnixPath::new(std::path::Path::new(&value("HOME")?)).map_err(|_| ())?,
        user: value("USER")?,
        logname: value("LOGNAME")?,
        shell: SessionChildUnixPath::new(std::path::Path::new(&value("SHELL")?)).map_err(|_| ())?,
        path: value("PATH")?,
        session_type: value("XDG_SESSION_TYPE")?,
        session_class: value("XDG_SESSION_CLASS")?,
        session_desktop,
        session_id: value("XDG_SESSION_ID")?,
        runtime_dir: SessionChildUnixPath::new(std::path::Path::new(&value("XDG_RUNTIME_DIR")?))
            .map_err(|_| ())?,
        seat: value("XDG_SEAT")?,
        vtnr: value("XDG_VTNR")?.parse().map_err(|_| ())?,
        dbus_session_bus_address: observed_vars.iter().find_map(|(candidate, value)| {
            (candidate == "DBUS_SESSION_BUS_ADDRESS").then(|| value.clone())
        }),
        imported_locale,
        forbidden_variables_present,
        user_bus_connected: true,
        cwd: runtime.home.clone(),
        exec_plan: runtime.exec_plan.clone(),
    })
}

fn install_runtime_environment(
    runtime: &SessionChildRuntimeContext,
    _username: &str,
) -> Result<(), ()> {
    if !runtime.environment.is_complete() {
        return Err(());
    }
    unsafe {
        libc::clearenv();
    }
    for (key, value) in runtime.environment.entries() {
        let key = std::ffi::CString::new(key.as_str()).map_err(|_| ())?;
        let value = std::ffi::CString::new(value.as_bytes()).map_err(|_| ())?;
        if unsafe { libc::setenv(key.as_ptr(), value.as_ptr(), 1) } != 0 {
            return Err(());
        }
    }
    Ok(())
}

const PROBE_HANDOFF_FD: libc::c_int = 5;

fn select_probe_context_for_profile(
    profile: bool, pam_context_present: bool, apply: impl FnOnce() -> Result<(), ()>,
) -> Result<(), ()> {
    if !profile { return Ok(()); }
    if !pam_context_present { return Err(()); }
    apply()
}

include!("environment_exec_p2.rs");
