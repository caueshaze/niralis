#[cfg(test)]
mod verified_reap_tests {
    use super::*;

    #[test]
    fn observes_real_child_exit_and_reap() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let shared = Arc::new(Mutex::new(child));
        let status =
            kill_and_reap_verified(&shared, Instant::now() + Duration::from_secs(3)).unwrap();
        assert!(!status.success());
        assert!(shared.lock().unwrap().try_wait().unwrap().is_some());
    }

    #[test]
    fn poisoned_child_ownership_is_indeterminate() {
        let child = std::process::Command::new("/bin/true").spawn().unwrap();
        let shared = Arc::new(Mutex::new(child));
        let copy = Arc::clone(&shared);
        let _ = std::thread::spawn(move || {
            let _held = copy.lock().unwrap();
            panic!("poison fixture");
        })
        .join();
        assert!(matches!(
            kill_and_reap_verified(&shared, Instant::now() + Duration::from_secs(1)),
            Err(SessionError::WorkerRecoveryIncomplete)
        ));
        let mut child = shared.lock().unwrap_err().into_inner();
        let _ = child.wait();
    }
    #[test]
    fn sent_probe_capability_stays_indeterminate_across_cancel() {
        use std::os::fd::OwnedFd;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("worker.sh");
        std::fs::write(&executable, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (mut child, supervisor, _) = spawn_worker(&executable, &[], false).unwrap();
        let stdout = child.stdout.take().unwrap();
        let (reader, reader_rx, reader_cancel_tx) = spawn_reader(stdout);
        let mut attempt = WorkerAttempt {
            child: Arc::new(Mutex::new(child)),
            retained_by_supervisor: false,
            supervisor_channel: Some(supervisor),
            direct_probe: None,
            fixture_supervisor_transport: None,
            pending_writer: None,
            writer: None,
            writer_rx: None,
            reader: Some(reader),
            reader_rx,
            reader_cancel_tx,
        };
        let (state, _) =
            crate::AttemptCancelState::new(crate::AttemptCancelIdentity::new(1, 11).unwrap());
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        state.begin_operation(1).unwrap();
        state.complete_executable_capture(1, fd, [8; 32]).unwrap();
        state.begin_reservation_with_executable(2).unwrap();
        state.complete_operation(2, true).unwrap();
        state.begin_spawn(3).unwrap();
        state
            .complete_spawn(3, true, Some(attempt.abort_hook()))
            .unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        state
            .send_executable_to_probe(state.identity(), &sender, &[5; 32])
            .unwrap();
        let _received = crate::capability_transport::receive(&receiver, &[5; 32]).unwrap();
        assert!(state.remote_executable_unconfirmed());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state
            .confirm_recovery(crate::RecoveryOutcome::Completed)
            .is_err());
        attempt.kill_and_reap();
        attempt.finish();
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
        state
            .confirm_recovery(crate::RecoveryOutcome::Indeterminate)
            .unwrap();
        assert_eq!(state.phase(), crate::AttemptCancelPhase::RecoveryIndeterminate);
    }
    #[test]
    fn busy_child_lock_is_indeterminate_and_retry_reaps() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let shared = Arc::new(Mutex::new(child));
        let held = shared.lock().unwrap();
        assert!(matches!(
            kill_and_reap_verified(&shared, Instant::now() + Duration::from_millis(100)),
            Err(SessionError::WorkerRecoveryIncomplete)
        ));
        drop(held);
        assert!(kill_and_reap_verified(&shared, Instant::now() + Duration::from_secs(3)).is_ok());
    }

    #[test]
    fn spawn_worker_sanitizes_explicitly_open_non_cloexec_fd6() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        std::fs::write(&worker, "#!/bin/sh\ntest ! -e /proc/self/fd/6\n").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let _ = unsafe { libc::dup2(fds[0], 6) };
            let flags = unsafe { libc::fcntl(6, libc::F_GETFD) };
            if flags >= 0 {
                let _ = unsafe { libc::fcntl(6, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
            }
            let ok = spawn_worker(&worker, &[], false)
                .and_then(|(mut child, supervisor, _)| {
                    let status = child.wait().map_err(|_| SessionError::WorkerIoFailed)?;
                    drop(supervisor);
                    Ok(status.success())
                })
                .unwrap_or(false);
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }
}
