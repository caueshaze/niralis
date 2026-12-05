    #[test]
    fn failed_probe_measurement_closes_received_executable_in_child() {
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ordinary-elf");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = std::fs::File::open(path).unwrap();
        assert!(super::verify_profile_executable(file, [1; 32]).is_err());
    }

    #[test]
    fn binary_syscall_executes_open_inode_after_path_replacement() {
        let _fixture = fixture_test_lock();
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
        let mut diagnostic = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(diagnostic.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(diagnostic[0]); }
            let _ = super::exec_binary_descriptor(
                file.as_raw_fd(),
                empty.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            );
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::write(diagnostic[1], (&errno as *const libc::c_int).cast(), std::mem::size_of_val(&errno));
                libc::_exit(127)
            };
        }
        unsafe { libc::close(diagnostic[1]); }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        let mut errno: libc::c_int = 0;
        let n = unsafe { libc::read(diagnostic[0], (&mut errno as *mut libc::c_int).cast(), std::mem::size_of_val(&errno)) };
        unsafe { libc::close(diagnostic[0]); }
        assert_eq!(libc::WEXITSTATUS(status), 0, "execveat diagnostic: bytes={n}, errno={errno}");
    }

    #[test]
    fn fixture_process_receives_fd_and_executes_that_inode() {
        let _fixture = fixture_test_lock();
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
        let mut diagnostic = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(diagnostic.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(diagnostic[0]); }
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
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::write(diagnostic[1], (&errno as *const libc::c_int).cast(), std::mem::size_of_val(&errno));
                libc::_exit(127)
            };
        }
        unsafe { libc::close(diagnostic[1]); }
        drop(receiver);
        niralis_session::capability_transport::send(&sender, &file, &binding).unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        let mut errno: libc::c_int = 0;
        let n = unsafe { libc::read(diagnostic[0], (&mut errno as *mut libc::c_int).cast(), std::mem::size_of_val(&errno)) };
        unsafe { libc::close(diagnostic[0]); }
        assert_eq!(libc::WEXITSTATUS(status), 0, "execveat diagnostic: bytes={n}, errno={errno}");
    }

    include!("handoff_exec_format_tests.rs");
