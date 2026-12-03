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

fn exec_final(
    plan: &niralis_session::SessionExecPlan,
    environment: &niralis_session_worker::SessionEnvironment,
    expected_verity: Option<[u8; 32]>,
    verified_capability: Option<niralis_discovery::verified_executable::VerifiedExecutable>,
) -> Result<(), &'static str> {
    // This continues to reject trusted profiles. No production capability
    // channel exists yet; lifting this gate requires transaction binding and
    // proven remote cleanup, not merely enabling this branch.
    plan.validate().map_err(|_| "exec_plan_validation")?;
    if plan.is_trusted_profile() {
        let expected = expected_verity.ok_or("verity_missing")?;
        let verified = verified_capability.ok_or("capability_missing")?;
        if verified.verity_digest() != &expected {
            return Err("verity_mismatch");
        }
        return exec_verified_executable(verified, plan, environment);
    }
    if expected_verity.is_some() || verified_capability.is_some() {
        return Err("unexpected_capability");
    }
    let executable_path = executable_path(&plan.executable)?;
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
    let is_script = executable_is_script(executable).map_err(|_| "script_inspection")?;
    if is_script {
        let script = readable_descriptor_for(executable).map_err(|_| "script_descriptor")?;
        unsafe { libc::close(executable) };
        executable = script;
    }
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
    let mut envp = entries
        .iter()
        .map(|entry| entry.as_ptr())
        .collect::<Vec<_>>();
    envp.push(std::ptr::null());
    let result = if is_script {
        // execveat(AT_EMPTY_PATH) cannot execute a #! script: the kernel must
        // reopen the script for its interpreter, but has no pathname for it.
        // Duplicate the already validated inode to a readable descriptor and
        // keep it open across exec. Its procfs link continues to name that
        // exact inode even if its catalogue path is replaced after validation.
        exec_script_from_descriptor(executable, argv.as_ptr(), envp.as_ptr())
            .map_err(|_| "script_descriptor")?
    } else {
        exec_binary_descriptor(
            executable,
            executable_name.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
        )
    };
    unsafe { libc::close(executable) };
    (result == 0).then_some(()).ok_or(if is_script {
        "script_exec"
    } else {
        "binary_exec"
    })
}

fn capability_requirements(
    profile: bool,
    measure: Option<[u8; 32]>,
    binding: Option<[u8; 32]>,
    launcher_pid: Option<u32>,
) -> Result<Option<([u8; 32], [u8; 32], u32)>, ()> {
    match (profile, measure, binding, launcher_pid) {
        (false, None, None, None) => Ok(None),
        (true, Some(m), Some(b), Some(pid)) if pid != 0 => Ok(Some((m, b, pid))),
        _ => Err(()),
    }
}

/// Second phase after Ready: authenticate the private peer and measure the
/// received FD. A confirmation is never sent for a failed verification.
fn receive_verified_capability<S: std::os::fd::AsRawFd>(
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
    let confirmation = SessionProbeCapabilityConfirmation {
        version: SESSION_EXEC_PROBE_VERSION,
        binding,
        verity_measure: *verified.verity_digest(),
        probe_pid: std::process::id(),
    };
    let bytes = serde_json::to_vec(&confirmation).map_err(|_| "capability_confirmation")?;
    if unsafe {
        libc::send(
            socket.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    } != bytes.len() as isize
    {
        return Err("capability_confirmation");
    }
    Ok(verified)
}

fn verify_profile_executable(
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

fn exec_binary_descriptor(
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

fn require_executable_cloexec(fd: libc::c_int) -> Result<(), &'static str> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err("executable_cloexec");
    }
    Ok(())
}

fn exec_verified_executable(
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

fn executable_path(executable: &[u8]) -> Result<std::ffi::CString, &'static str> {
    std::ffi::CString::new(executable).map_err(|_| "executable_path")
}

fn executable_is_script(executable: libc::c_int) -> Result<bool, ()> {
    let readable = readable_descriptor_for(executable)?;
    let mut prefix = [0_u8; 2];
    let read = unsafe { libc::read(readable, prefix.as_mut_ptr().cast(), prefix.len()) };
    unsafe { libc::close(readable) };
    if read < 0 {
        return Err(());
    }
    Ok(prefix == *b"#!")
}

fn readable_descriptor_for(executable: libc::c_int) -> Result<libc::c_int, ()> {
    let descriptor_path =
        std::ffi::CString::new(format!("/proc/self/fd/{executable}")).map_err(|_| ())?;
    let readable =
        unsafe { libc::open(descriptor_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    (readable >= 0).then_some(readable).ok_or(())
}

fn exec_script_from_descriptor(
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

#[cfg(test)]
mod tests {
    use super::{
        exec_script_from_descriptor, executable_is_script, executable_path, readable_descriptor_for,
    };
    use std::os::unix::ffi::OsStrExt;

    fn open_path(path: &std::path::Path) -> libc::c_int {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
        unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        }
    }

    #[test]
    fn selinux_is_prepared_before_receive_but_applied_after_commit() {
        let flow = include_str!("main_flow.rs");
        let prepared = flow.find("PreparedSelinuxExec::prepare()").unwrap();
        let receive = flow.find("receive_verified_capability(socket").unwrap();
        let commit = flow.find("if !read_commit()").unwrap();
        let apply = flow.find("prepared.apply_pending(context)").unwrap();
        assert!(prepared < receive && receive < commit && commit < apply);
    }

    #[test]
    fn prepare_and_commit_are_distinct_versioned_messages() {
        use niralis_session_worker::{
            SessionChildCommit, SessionChildEnvelope, SESSION_CHILD_PROTOCOL_VERSION,
        };
        let encode = |message| {
            let mut bytes = serde_json::to_vec(&SessionChildEnvelope {
                version: SESSION_CHILD_PROTOCOL_VERSION,
                message,
            })
            .unwrap();
            bytes.push(b'\n');
            bytes
        };
        let mut prepare = std::io::Cursor::new(encode(SessionChildCommit::PrepareCapability));
        assert_eq!(
            super::read_control_message(&mut prepare),
            Some(SessionChildCommit::PrepareCapability)
        );
        let mut commit = std::io::Cursor::new(encode(SessionChildCommit::Exec));
        assert_eq!(
            super::read_control_message(&mut commit),
            Some(SessionChildCommit::Exec)
        );
        let mut old = std::io::Cursor::new(
            format!(
                "{{\"version\":{},\"message\":\"PrepareCapability\"}}\n",
                SESSION_CHILD_PROTOCOL_VERSION - 1
            )
            .into_bytes(),
        );
        assert_eq!(super::read_control_message(&mut old), None);
        assert_eq!(
            super::read_control_message(&mut std::io::Cursor::new(b"{\"version\":13}")),
            None
        );
    }

    #[test]
    fn connected_stream_fixture_refuses_fd_without_verity() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ordinary-elf");
        std::fs::copy("/bin/true", &path).unwrap();
        let file: OwnedFd = std::fs::File::open(path).unwrap().into();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let binding = [0x32; 32];
        niralis_session::capability_transport::send(&sender, &file, &binding).unwrap();
        let parent_pid = std::process::id();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(sender);
            let rejected =
                super::receive_verified_capability(receiver, parent_pid, binding, [0x21; 32])
                    .is_err();
            unsafe { libc::_exit(if rejected { 0 } else { 1 }) };
        }
        drop(receiver);
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn capability_phase_requires_complete_profile_binding() {
        let m = Some([1; 32]);
        let b = Some([2; 32]);
        assert_eq!(
            super::capability_requirements(false, None, None, None),
            Ok(None)
        );
        assert_eq!(
            super::capability_requirements(true, m, b, Some(1)),
            Ok(Some(([1; 32], [2; 32], 1)))
        );
        assert!(super::capability_requirements(true, None, None, None).is_err());
        assert!(super::capability_requirements(true, m, None, Some(1)).is_err());
        assert!(super::capability_requirements(true, m, b, Some(0)).is_err());
        assert!(super::capability_requirements(false, m, b, Some(1)).is_err());
    }

    #[test]
    fn capability_phase_rejects_unprotected_wrong_binding_and_wrong_peer_without_confirmation() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixDatagram;
        for case in 0..3 {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("ordinary-elf");
            std::fs::copy("/bin/true", &path).unwrap();
            let file: OwnedFd = std::fs::File::open(path).unwrap().into();
            let (sender, receiver) = UnixDatagram::pair().unwrap();
            sender
                .set_read_timeout(Some(std::time::Duration::from_millis(300)))
                .unwrap();
            let binding = [7; 32];
            niralis_session::capability_transport::send(&sender, &file, &binding).unwrap();
            let parent_pid = std::process::id();
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                drop(sender);
                let expected_pid = if case == 2 {
                    parent_pid.wrapping_add(1)
                } else {
                    parent_pid
                };
                let expected_binding = if case == 1 { [8; 32] } else { binding };
                let refused = super::receive_verified_capability(
                    receiver,
                    expected_pid,
                    expected_binding,
                    [9; 32],
                )
                .is_err();
                unsafe { libc::_exit(if refused { 0 } else { 1 }) };
            }
            drop(receiver);
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 0);
            assert!(
                sender.recv(&mut [0u8; 256]).is_err(),
                "must not confirm refused FD"
            );
        }
    }

    #[test]
    fn profile_nondumpable_blocks_same_user_proc_fd_inspection() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        if unsafe { libc::geteuid() } == 0 { return; }
        let file = tempfile::tempfile().unwrap();
        let fd = file.as_raw_fd();
        let (mut parent, mut child_channel) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(parent);
            let mut command = [0u8; 1];
            let baseline_ready = child_channel.write_all(&[2]).is_ok();
            let baseline_read = child_channel.read_exact(&mut command).is_ok();
            let ok = super::restrict_profile_dumpability().is_ok();
            let sent = child_channel.write_all(&[u8::from(ok)]).is_ok();
            let read = child_channel.read_exact(&mut command).is_ok();
            unsafe { libc::_exit(if baseline_ready && baseline_read && ok && sent && read { 0 } else { 1 }) };
        }
        drop(child_channel);
        let mut ready = [0u8; 1];
        parent.read_exact(&mut ready).unwrap();
        let target = format!("/proc/{pid}/fd/{fd}");
        let baseline_fd_accessible = std::fs::read_link(&target).is_ok();
        let baseline_exe_accessible = std::fs::metadata(format!("/proc/{pid}/exe")).is_ok();
        parent.write_all(&[2]).unwrap();
        parent.read_exact(&mut ready).unwrap();
        let denied = std::fs::read_link(target).is_err();
        // The unprivileged same-user supervisor would also lose access to the
        // executable metadata needed by its current revalidation path.
        let exe_denied = std::fs::metadata(format!("/proc/{pid}/exe")).is_err();
        parent.write_all(&[1]).unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(ready, [1]);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert!(baseline_fd_accessible && baseline_exe_accessible, "fixture requires baseline access");
        assert!(denied, "same-user proc fd access must be denied in this environment");
        assert!(exe_denied, "same-user proc exe access must be denied in this environment");
    }

    #[test]
    fn ordinary_exec_after_nondumpable_fixture_resets_dumpability() {
        use std::os::unix::process::CommandExt;
        const FLAG: &str = "NIRALIS_I1C_DUMPABLE_EXEC_FIXTURE";
        if std::env::var_os(FLAG).is_some() {
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 1);
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.arg("--exact").arg("tests::ordinary_exec_after_nondumpable_fixture_resets_dumpability").env(FLAG, "1");
        unsafe {
            command.pre_exec(|| {
                super::restrict_profile_dumpability().map_err(|_| std::io::Error::other("PR_SET_DUMPABLE"))
            });
        }
        assert!(command.status().unwrap().success());
    }

    #[test]
    fn profile_closes_unexpected_inherited_fds_in_isolated_process() {
        use std::os::fd::AsRawFd;
        let socket = std::os::unix::net::UnixDatagram::pair().unwrap();
        let fd = unsafe { libc::fcntl(socket.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 128) };
        assert!(fd >= 128);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let mapped = unsafe { libc::dup2(fd, 3) } == 3;
            let closed = mapped && super::close_unexpected_profile_fds().is_ok()
                && unsafe { libc::fcntl(3, libc::F_GETFD) } == -1
                && unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1;
            unsafe { libc::_exit(if closed { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        unsafe { libc::close(fd) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn failed_probe_measurement_closes_received_executable_in_child() {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ordinary-elf");
        std::fs::copy("/bin/true", &path).unwrap();
        let file: OwnedFd = std::fs::File::open(path).unwrap().into();
        let mut expected = unsafe { std::mem::zeroed::<libc::stat>() };
        assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut expected) }, 0);
        let (sender, receiver) = UnixStream::pair().unwrap();
        niralis_session::capability_transport::send(&sender, &file, &[51; 32]).unwrap();
        let parent_pid = std::process::id();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(sender);
            drop(file);
            let rejected = super::receive_verified_capability(receiver, parent_pid, [51; 32], [52; 32]).is_err();
            let mut leaked = false;
            for candidate in 0..1024 {
                let mut actual = unsafe { std::mem::zeroed::<libc::stat>() };
                if unsafe { libc::fstat(candidate, &mut actual) } == 0
                    && actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino {
                    leaked = true;
                }
            }
            unsafe { libc::_exit(if rejected && !leaked { 0 } else { 1 }) };
        }
        drop(receiver);
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn exec_guard_rejects_missing_or_invalid_cloexec() {
        use std::os::fd::AsRawFd;
        let file = tempfile::tempfile().unwrap();
        let fd = file.as_raw_fd();
        assert!(super::require_executable_cloexec(fd).is_ok());
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let changed = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == 0;
            let rejected = super::require_executable_cloexec(fd).is_err();
            unsafe { libc::_exit(if changed && rejected { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert!(super::require_executable_cloexec(-1).is_err());
    }

    #[test]
    fn fixture_fd_closes_at_execveat_even_for_dynamic_loader() {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open("/bin/sh").unwrap();
        let fd = file.as_raw_fd();
        assert_ne!(unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        let empty = std::ffi::CString::new("").unwrap();
        let shell = std::ffi::CString::new("sh").unwrap();
        let option = std::ffi::CString::new("-c").unwrap();
        let script = std::ffi::CString::new(format!("test ! -e /proc/self/fd/{fd}")).unwrap();
        let argv = [shell.as_ptr(), option.as_ptr(), script.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let _ = super::exec_binary_descriptor(fd, empty.as_ptr(), argv.as_ptr(), envp.as_ptr());
            unsafe { libc::_exit(127) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn profile_verification_rejects_unprotected_real_elf() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ordinary-elf");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = std::fs::File::open(path).unwrap();
        assert!(super::verify_profile_executable(file, [1; 32]).is_err());
    }

    #[test]
    fn binary_syscall_executes_open_inode_after_path_replacement() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("program");
        std::fs::copy("/bin/true", &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::rename(&path, directory.path().join("old")).unwrap();
        std::fs::write(&path, b"not an executable").unwrap();
        let empty = std::ffi::CString::new("").unwrap();
        let arg = std::ffi::CString::new("fixture").unwrap();
        let argv = [arg.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let _ = super::exec_binary_descriptor(
                file.as_raw_fd(),
                empty.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            );
            unsafe { libc::_exit(127) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn fixture_process_receives_fd_and_executes_that_inode() {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixDatagram;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("program");
        std::fs::copy("/bin/true", &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file: OwnedFd = std::fs::File::open(&path).unwrap().into();
        std::fs::rename(&path, directory.path().join("old")).unwrap();
        std::fs::write(&path, b"invalid replacement").unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let binding = [42; 32];
        let empty = std::ffi::CString::new("").unwrap();
        let arg = std::ffi::CString::new("fixture").unwrap();
        let argv = [arg.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(sender);
            drop(file);
            let fd = match niralis_session::capability_transport::receive(&receiver, &binding) {
                Ok(fd) => fd,
                Err(_) => unsafe { libc::_exit(126) },
            };
            let _ = super::exec_binary_descriptor(
                fd.as_raw_fd(),
                empty.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            );
            unsafe { libc::_exit(127) };
        }
        drop(receiver);
        niralis_session::capability_transport::send(&sender, &file, &binding).unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn recognizes_shebang_scripts_without_classifying_elf_like_files_as_scripts() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let script = directory.path().join("session-script");
        let binary = directory.path().join("session-binary");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
        std::fs::write(&binary, b"\x7fELF").expect("write binary-like file");

        let script_fd = open_path(&script);
        let binary_fd = open_path(&binary);
        assert!(script_fd >= 0 && binary_fd >= 0, "open test files");
        assert!(executable_is_script(script_fd).expect("inspect script"));
        assert!(!executable_is_script(binary_fd).expect("inspect binary"));
        unsafe {
            libc::close(script_fd);
            libc::close(binary_fd);
        }
    }

    #[test]
    fn executable_path_is_nul_terminated_before_adjacent_non_nul_bytes() {
        let bytes = b"/usr/bin/niri-session".to_vec();
        let path = executable_path(&bytes).expect("valid executable path");
        let mut adjacent = path.into_bytes_with_nul();
        adjacent.extend_from_slice(b"not-part-of-the-path");

        assert_eq!(&adjacent[..bytes.len()], bytes.as_slice());
        assert_eq!(adjacent[bytes.len()], 0);
        assert_eq!(&adjacent[bytes.len() + 1..], b"not-part-of-the-path");
    }

    #[test]
    fn executes_a_shebang_script_from_a_readable_pinned_descriptor() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let script = directory.path().join("session-script");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("mark script executable");
        let path_fd = open_path(&script);
        assert!(path_fd >= 0, "open script");
        let script_fd = readable_descriptor_for(path_fd).expect("duplicate readable descriptor");
        unsafe { libc::close(path_fd) };

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork test child");
        if pid == 0 {
            let argv0 = std::ffi::CString::new("session-script").expect("argv");
            let path = std::ffi::CString::new("PATH=/usr/bin:/bin").expect("environment");
            let argv = [argv0.as_ptr(), std::ptr::null()];
            let envp = [path.as_ptr(), std::ptr::null()];
            let _ = exec_script_from_descriptor(script_fd, argv.as_ptr(), envp.as_ptr());
            unsafe { libc::_exit(127) };
        }
        unsafe { libc::close(script_fd) };
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}
