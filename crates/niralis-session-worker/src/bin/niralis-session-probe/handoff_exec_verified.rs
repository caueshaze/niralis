use super::*;

pub(super) type ProfileCapabilityRequirements = ([u8; 32], [u8; 32], u32);

pub(super) fn capability_requirements(
    profile: bool,
    measure: Option<[u8; 32]>,
    binding: Option<[u8; 32]>,
    launcher_pid: Option<u32>,
) -> Result<Option<ProfileCapabilityRequirements>, ()> {
    match (profile, measure, binding, launcher_pid) {
        (false, None, None, None) => Ok(None),
        (true, Some(m), Some(b), Some(pid)) if pid != 0 => Ok(Some((m, b, pid))),
        _ => Err(()),
    }
}

/// Second phase after Ready: authenticate the private peer and measure the
/// received FD. A confirmation is never sent for a failed verification.
pub(super) fn receive_verified_capability<S: std::os::fd::AsRawFd>(
    socket: S,
    expected_launcher_pid: u32,
    binding: [u8; 32],
    expected_verity: [u8; 32],
) -> Result<niralis_discovery::verified_executable::VerifiedExecutable, &'static str> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if expected_launcher_pid == 0
        || unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        } != 0
        || length as usize != std::mem::size_of::<libc::ucred>()
        || credentials.pid <= 0
        || credentials.pid as u32 != expected_launcher_pid
    {
        return Err("capability_peer");
    }
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of_val(&timeout) as libc::socklen_t,
        )
    } != 0
    {
        return Err("capability_timeout");
    }
    let fd = niralis_session::capability_transport::receive(&socket, &binding)
        .map_err(|_| "capability_receive")?;
    let verified = verify_profile_executable(std::fs::File::from(fd), expected_verity)?;
    #[cfg(feature = "worker-test-fixtures")]
    if let Some(marker) = std::env::var_os("NIRALIS_TEST_HOLD_RECEIVED_CAPABILITY") {
        std::fs::write(marker, std::process::id().to_string()).map_err(|_| "fixture_barrier")?;
        std::thread::park_timeout(std::time::Duration::from_secs(10));
    }
    let confirmation = SessionProbeCapabilityConfirmation {
        version: SESSION_EXEC_PROBE_VERSION,
        binding,
        verity_measure: *verified.verity_digest(),
        probe_pid: std::process::id(),
    };
    let bytes = serde_json::to_vec(&confirmation).map_err(|_| "capability_confirmation")?;
    let writer = niralis_session::confirmation_pipe::ConfirmationWriter::receive(&socket, &binding)
        .map_err(|_| "confirmation_pipe")?;
    writer.confirm(&bytes).map_err(|_| "capability_confirmation")?;
    Ok(verified)
}

pub(super) fn verify_profile_executable(
    file: std::fs::File,
    expected: [u8; 32],
) -> Result<niralis_discovery::verified_executable::VerifiedExecutable, &'static str> {
    let verified = niralis_discovery::verified_executable::VerifiedExecutable::measure(file)
        .map_err(|_| "verity_measure")?;
    if verified.verity_digest() != &expected {
        return Err("verity_mismatch");
    }
    Ok(verified)
}

pub(super) fn exec_binary_descriptor(
    fd: libc::c_int,
    empty: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> libc::c_long {
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            fd,
            empty,
            argv,
            envp,
            libc::AT_EMPTY_PATH,
        )
    }
}

pub(super) fn require_executable_cloexec(fd: libc::c_int) -> Result<(), &'static str> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err("executable_cloexec");
    }
    Ok(())
}

pub(super) fn exec_verified_executable(
    verified: niralis_discovery::verified_executable::VerifiedExecutable,
    plan: &niralis_session::SessionExecPlan,
    environment: &niralis_session_worker::SessionEnvironment,
) -> Result<(), &'static str> {
    use std::os::fd::AsRawFd;
    let file = verified.into_file();
    require_executable_cloexec(file.as_raw_fd())?;
    let empty = std::ffi::CString::new("").map_err(|_| "executable_name")?;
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
    let mut envp = entries
        .iter()
        .map(|entry| entry.as_ptr())
        .collect::<Vec<_>>();
    envp.push(std::ptr::null());
    let _ = exec_binary_descriptor(
        file.as_raw_fd(),
        empty.as_ptr(),
        argv.as_ptr(),
        envp.as_ptr(),
    );
    Err("binary_exec")
}

pub(super) fn executable_path(executable: &[u8]) -> Result<std::ffi::CString, &'static str> {
    std::ffi::CString::new(executable).map_err(|_| "executable_path")
}

pub(super) fn executable_is_script(executable: libc::c_int) -> Result<bool, ()> {
    let readable = readable_descriptor_for(executable)?;
    let mut prefix = [0_u8; 2];
    let read = unsafe { libc::read(readable, prefix.as_mut_ptr().cast(), prefix.len()) };
    unsafe { libc::close(readable) };
    if read < 0 {
        return Err(());
    }
    Ok(prefix == *b"#!")
}

pub(super) fn readable_descriptor_for(executable: libc::c_int) -> Result<libc::c_int, ()> {
    let descriptor_path =
        std::ffi::CString::new(format!("/proc/self/fd/{executable}")).map_err(|_| ())?;
    let readable =
        unsafe { libc::open(descriptor_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    (readable >= 0).then_some(readable).ok_or(())
}

pub(super) fn exec_script_from_descriptor(
    executable: libc::c_int,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> Result<libc::c_long, ()> {
    if unsafe { libc::fcntl(executable, libc::F_SETFD, 0) } < 0 {
        return Err(());
    }
    let path = std::ffi::CString::new(format!("/proc/self/fd/{executable}")).map_err(|_| ())?;
    Ok(unsafe { libc::execve(path.as_ptr(), argv, envp) as libc::c_long })
}

