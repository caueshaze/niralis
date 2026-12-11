fn read_handoff() -> Result<SessionProbeHandoff, ()> {
    let mut file = unsafe { std::fs::File::from_raw_fd(PROBE_HANDOFF_FD) };
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(());
    }
    let handoff: SessionProbeHandoff = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !handoff.valid_contract() {
        return Err(());
    }
    Ok(handoff)
}

fn read_control_message(input: &mut impl Read) -> Option<SessionChildCommit> {
    let mut bytes = Vec::new();
    let mut byte = [0_u8; 1];
    while bytes.len() <= 1024 * 1024 {
        input.read_exact(&mut byte).ok()?;
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    if bytes.len() > 1024 * 1024 || bytes.last() != Some(&b'\n') {
        return None;
    }
    let message: SessionChildEnvelope<SessionChildCommit> =
        serde_json::from_slice(&bytes[..bytes.len() - 1]).ok()?;
    (message.version == SESSION_CHILD_PROTOCOL_VERSION).then_some(message.message)
}

fn read_commit() -> bool {
    matches!(
        read_control_message(&mut std::io::stdin().lock()),
        Some(SessionChildCommit::Exec)
    )
}

// FD 5's sealed handoff was consumed by read_handoff and FD 3's terminal
// proof is complete. Keep only standard FDs and status FD 4 before receiving
// the executable. This is not a sandbox: new syscalls remain available.
fn close_unexpected_profile_fds() -> Result<(), ()> {
    let fd3 = unsafe { libc::syscall(libc::SYS_close_range, 3u32, 3u32, 0u32) };
    if fd3 != 0 { return Err(()); }
    let rest = unsafe { libc::syscall(libc::SYS_close_range, 5u32, u32::MAX, 0u32) };
    if rest == 0 { Ok(()) } else { Err(()) }
}

/// Narrow same-user process inspection during the profile capability window.
/// This does not confine the probe, block privileged tracers, restrict outgoing
/// SCM_RIGHTS, prevent cgroup migration, or establish trust in loaded code.
fn restrict_profile_dumpability() -> Result<(), ()> {
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(());
    }
    if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(());
    }
    Ok(())
}

fn read_prepare_capability() -> bool {
    matches!(
        read_control_message(&mut std::io::stdin().lock()),
        Some(SessionChildCommit::PrepareCapability)
    )
}

fn write_final_exec_failure(stage: &str) {
    let failure = FinalExecFailure {
        stage: stage.to_owned(),
        errno: std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    };
    if let Ok(bytes) = serde_json::to_vec(&failure) {
        unsafe {
            libc::write(4, bytes.as_ptr().cast(), bytes.len());
        }
    }
}

struct ExecArgvEnvp {
    executable_name: std::ffi::CString,
    _args: Vec<std::ffi::CString>,
    _entries: Vec<std::ffi::CString>,
    argv: Vec<*const std::ffi::c_char>,
    envp: Vec<*const std::ffi::c_char>,
}

fn build_exec_argv_envp(
    plan: &niralis_session::SessionExecPlan,
    environment: &niralis_session_worker::SessionEnvironment,
) -> Result<ExecArgvEnvp, &'static str> {
    let executable_name =
        std::ffi::CString::new(Vec::<u8>::new()).map_err(|_| "executable_name")?;
    let args = plan
        .argv
        .iter()
        .map(|arg| std::ffi::CString::new(arg.clone()).map_err(|_| "argv_encoding"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv = args.iter().map(|arg| arg.as_ptr()).collect::<Vec<_>>();
    argv.push(std::ptr::null());
    let mut entries = Vec::new();
    for (name, value) in environment.entries() {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(b'=');
        bytes.extend_from_slice(value.as_bytes());
        entries.push(std::ffi::CString::new(bytes).map_err(|_| "environment_encoding")?);
    }
    let mut envp = entries.iter().map(|entry| entry.as_ptr()).collect::<Vec<_>>();
    envp.push(std::ptr::null());
    Ok(ExecArgvEnvp {
        executable_name,
        _args: args,
        _entries: entries,
        argv,
        envp,
    })
}

fn exec_final(
    plan: &niralis_session::SessionExecPlan,
    environment: &niralis_session_worker::SessionEnvironment,
    expected_verity: Option<[u8; 32]>,
    verified_capability: Option<niralis_discovery::verified_executable::VerifiedExecutable>,
) -> Result<(), &'static str> {
    // TrustedProfile plans are validated by full contract here; the
    // verified-capability branch below additionally requires the
    // transaction-bound executable FD and matching fs-verity digest
    // received over SCM_RIGHTS. (validate() remains the Traditional-only
    // operational gate for non-probe launchers.)
    plan.validate_contract()
        .map_err(|_| "exec_plan_validation")?;
    if plan.is_trusted_profile() {
        let expected = expected_verity.ok_or("verity_missing")?;
        let verified = verified_capability.ok_or("capability_missing")?;
        if verified.verity_digest() != &expected {
            return Err("verity_mismatch");
        }
        return verified_exec::exec_verified_executable(verified, plan, environment);
    }
    if expected_verity.is_some() || verified_capability.is_some() {
        return Err("unexpected_capability");
    }
    let executable_path = verified_exec::executable_path(&plan.executable)?;
    let mut executable = unsafe {
        libc::open(
            executable_path.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if executable < 0 {
        return Err("executable_open");
    }
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    let valid_executable = unsafe { libc::fstat(executable, &mut stat) == 0 }
        && (stat.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (stat.st_mode & 0o111) != 0;
    if !valid_executable {
        unsafe { libc::close(executable) };
        return Err("executable_type");
    }
    let is_script = verified_exec::executable_is_script(executable).map_err(|_| "script_inspection")?;
    if is_script {
        let script = verified_exec::readable_descriptor_for(executable).map_err(|_| "script_descriptor")?;
        unsafe { libc::close(executable) };
        executable = script;
    }
    let exec_argv_envp = build_exec_argv_envp(plan, environment)?;
    let result = if is_script {
        // execveat(AT_EMPTY_PATH) cannot execute a #! script: the kernel must
        // reopen the script for its interpreter, but has no pathname for it.
        // Duplicate the already validated inode to a readable descriptor and
        // keep it open across exec. Its procfs link continues to name that
        // exact inode even if its catalogue path is replaced after validation.
        verified_exec::exec_script_from_descriptor(
            executable,
            exec_argv_envp.argv.as_ptr(),
            exec_argv_envp.envp.as_ptr(),
        )
            .map_err(|_| "script_descriptor")?
    } else {
        verified_exec::exec_binary_descriptor(
            executable,
            exec_argv_envp.executable_name.as_ptr(),
            exec_argv_envp.argv.as_ptr(),
            exec_argv_envp.envp.as_ptr(),
        )
    };
    unsafe { libc::close(executable) };
    (result == 0).then_some(()).ok_or(if is_script {
        "script_exec"
    } else {
        "binary_exec"
    })
}

#[path = "handoff_exec_verified.rs"]
mod verified_exec;

#[cfg(test)] #[path = "handoff_exec_capability_phase_tests.rs"] mod capability_phase_tests;
