    #[test]
    fn profile_nondumpable_blocks_same_user_proc_fd_inspection() {
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
        use std::os::unix::process::CommandExt;
        const FLAG: &str = "NIRALIS_I1C_DUMPABLE_EXEC_FIXTURE";
        if std::env::var_os(FLAG).is_some() {
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 1);
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.arg("--exact").arg("capability_phase_tests::ordinary_exec_after_nondumpable_fixture_resets_dumpability").env(FLAG, "1");
        unsafe {
            command.pre_exec(|| {
                super::restrict_profile_dumpability().map_err(|_| std::io::Error::other("PR_SET_DUMPABLE"))
            });
        }
        assert!(command.status().unwrap().success());
    }

    #[test]
    fn profile_closes_unexpected_inherited_fds_in_isolated_process() {
        let _fixture = fixture_test_lock();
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
fn writable_elf_descriptor_causes_etxtbsy_until_closed() {
    let _fixture = fixture_test_lock();
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("elf");
    std::fs::copy("/bin/true", &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let error = std::process::Command::new(&path).status().unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ETXTBSY));
    drop(writer);
    assert!(std::process::Command::new(&path).status().unwrap().success());
}
