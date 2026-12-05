#[cfg(test)]
mod tests {
    use super::{
        exec_script_from_descriptor, executable_is_script, executable_path, readable_descriptor_for,
    };
    use std::os::unix::ffi::OsStrExt;

    // fork-based tests share a process: without coordination a child can
    // inherit another test's temporary writable ELF before exec closes it.
    fn fixture_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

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
        let _fixture = fixture_test_lock();
        let flow = include_str!("main_flow.rs");
        let prepared = flow.find("PreparedSelinuxExec::prepare()").unwrap();
        let receive = flow.find("receive_verified_capability(socket").unwrap();
        let commit = flow.find("if !read_commit()").unwrap();
        let apply = flow.find("prepared.apply_pending(context)").unwrap();
        assert!(prepared < receive && receive < commit && commit < apply);
    }

    #[test]
    fn prepare_and_commit_are_distinct_versioned_messages() {
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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
        let _fixture = fixture_test_lock();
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

    include!("handoff_exec_fixture_isolation.rs");

    include!("handoff_exec_p2_p2_p2.rs");
}
