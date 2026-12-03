#[cfg(test)]
mod deferred_request_tests {
    use super::*;
    use niralis_protocol::{SessionInfo, SessionKind};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn request_is_not_sent_until_supervisor_releases_writer() {
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        let ready = root.path().join("ready");
        let seen = root.path().join("seen");
        std::fs::write(&worker, "#!/bin/sh\nprintf ready > \"$TEST_READY\"\nIFS= read -r line || exit 1\nprintf seen > \"$TEST_SEEN\"\n").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let request = WorkerRequest::PrepareSession {
            request: crate::SessionRequest {
                username: "fixture".into(),
                session: SessionInfo {
                    id: "niri".into(),
                    name: "Niri".into(),
                    kind: SessionKind::Wayland,
                },
            },
        };
        let environment = vec![
            ("TEST_READY".into(), ready.to_string_lossy().into_owned()),
            ("TEST_SEEN".into(), seen.to_string_lossy().into_owned()),
        ];
        let mut attempt = WorkerAttempt::spawn(&worker, &environment, request, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(!seen.exists());
        attempt.wait_writer(deadline).unwrap();
        let status = attempt.wait_child(deadline).unwrap().unwrap();
        assert!(status.success());
        assert!(seen.exists());
    }
    #[test]
    fn profile_spawn_does_not_install_worker_capability_channel() {
        use crate::exec_plan_worker_contract_tests::{profile_plan, req_binding, tx_identity};
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        std::fs::write(&worker, "#!/bin/sh\ntest \"${NIRALIS_WORKER_CAPABILITY_FD:-absent}\" = absent || exit 1\nIFS= read -r line\n").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let conn = req_binding();
        let tx = tx_identity();
        let mut plan = profile_plan();
        plan.bind_worker_transaction(&tx, Some(&conn)).unwrap();
        let request = WorkerRequest::PamSession(crate::WorkerPamSessionRequest { probe_rendezvous: None,
            request: crate::SessionRequest {
                username: "fixture".into(),
                session: SessionInfo {
                    id: "niri".into(),
                    name: "Niri".into(),
                    kind: SessionKind::Wayland,
                },
            },
            connection: Some(conn),
            launch_plan: Box::new(plan),
            expected_launch_mode: crate::SessionExecPlanMode::TrustedProfile,
            pam_service: "fixture".into(),
            password: crate::WorkerSecret::new("x".into()),
            session_child_path: Box::new("/child".into()),
            session_probe_path: Box::new("/probe".into()),
            control_path: Box::new("".into()),
            worker_id: "tx-lifecycle-1".into(),
            launcher_pid: std::process::id(),
            transaction: Box::new(tx),
        });
        let env = vec![("NIRALIS_WORKER_CAPABILITY_FD".to_string(), "6".to_string())];
        let mut attempt = match WorkerAttempt::spawn(&worker, &env, request, false) {
            Ok(attempt) => attempt,
            Err(SessionError::WorkerSpawnFailed) => {
                // This environment can prohibit socket(AF_UNIX). Verify that
                // exact limitation rather than treating it as a pass.
                match std::os::unix::net::UnixListener::bind(root.path().join("permission-probe")) {
                    Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                        eprintln!("listener-dependent profile spawn not exercised: AF_UNIX EPERM");
                        return;
                    }
                    other => panic!("unexpected spawn failure; socket probe={other:?}"),
                }
            }
            Err(error) => panic!("unexpected profile spawn error: {error:?}"),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        attempt.wait_writer(deadline).unwrap();
        assert!(attempt.wait_child(deadline).unwrap().unwrap().success());
    }

    #[test]
    fn duplicated_socketpair_receiver_can_take_the_queued_fd_in_another_process() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixDatagram;
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let file: OwnedFd = tempfile::tempfile().unwrap().into();
        let binding = [19; 32];
        crate::capability_transport::send(&sender, &file, &binding).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(sender);
            let received = crate::capability_transport::receive(&receiver, &binding);
            unsafe { libc::_exit(if received.is_ok() { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert!(crate::capability_transport::receive(&receiver, &binding).is_err());
    }

    #[test]
    fn probe_reap_does_not_prove_an_externally_forwarded_fd_was_discarded() {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::{UnixDatagram, UnixStream};
        let (launcher, probe) = UnixStream::pair().unwrap();
        let (external_sender, external_receiver) = UnixDatagram::pair().unwrap();
        external_receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(launcher);
            drop(external_receiver);
            let status = crate::capability_transport::receive(&probe, &[21; 32])
                .and_then(|received| crate::capability_transport::send(&external_sender, &received, &[22; 32]));
            unsafe { libc::_exit(if status.is_ok() { 0 } else { 1 }) };
        }
        drop(probe);
        drop(external_sender);
        crate::capability_transport::send(&launcher, &fd, &[21; 32]).unwrap();
        drop(fd);
        drop(launcher);
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        let forwarded = crate::capability_transport::receive(&external_receiver, &[22; 32]).unwrap();
        assert!(unsafe { libc::fcntl(forwarded.as_raw_fd(), libc::F_GETFD) } >= 0);
    }

    #[test]
    fn spawn_worker_never_inherits_fd6_capability_channel() {
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        std::fs::write(&worker, "#!/bin/sh\ntest ! -e /proc/self/fd/6\n").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (mut child, supervisor, _) = spawn_worker(&worker, &[], false).unwrap();
        assert!(child.wait().unwrap().success());
        drop(supervisor);
    }
}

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
}
