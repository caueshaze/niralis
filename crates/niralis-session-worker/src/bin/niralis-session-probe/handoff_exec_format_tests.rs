    #[test]
    fn recognizes_shebang_scripts_without_classifying_elf_like_files_as_scripts() {
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
