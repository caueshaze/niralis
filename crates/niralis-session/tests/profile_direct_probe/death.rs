fn kill_fixture_process_from_record(root: &Path, field: &str) {
    use std::os::fd::FromRawFd;
    let records = std::fs::read_dir(root.join("recovery")).unwrap();
    let record = records
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .expect("persisted fixture recovery record");
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
    let pid = value[field].as_u64().expect("fixture process pid") as libc::pid_t;
    assert!(pid > 1 && pid != std::process::id() as libc::pid_t);
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(
        raw >= 0,
        "fixture pidfd_open failed: {}",
        std::io::Error::last_os_error()
    );
    let pinned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pinned.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        },
        0
    );
}

#[test]
fn fixture_process_death_after_transfer_retains_seat_and_durable_record() {
    use std::sync::mpsc;
    for field in ["worker_pid", "leader_pid"] {
        let root = tempfile::Builder::new()
            .prefix("i1c-death-")
            .tempdir_in(workspace_target_debug())
            .unwrap();
        let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
        let launcher = setup_launcher(root.path(), true);
        let (request, plan, binding) = build_profile_request(&path, dev, ino);
        let cancel = install_captured_executable(fd, digest);
        let (arrived_tx, arrived_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        launcher.fixture_on_after_transfer(Box::new(move || {
            arrived_tx.send(()).unwrap();
            resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let launch = launcher.clone();
        let launch_cancel = cancel.clone();
        let thread = std::thread::spawn(move || {
            launch.fixture_start_pam_session_with_cancel(
                request,
                plan,
                SessionExecPlanMode::TrustedProfile,
                "fixture".into(),
                WorkerSecret::new("fixture".into()),
                Some(binding),
                1,
                launch_cancel,
            )
        });
        arrived_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        kill_fixture_process_from_record(root.path(), field);
        resume_tx.send(()).unwrap();
        assert_eq!(
            thread.join().unwrap().unwrap_err(),
            SessionError::WorkerRecoveryIncomplete,
            "{field}"
        );
        assert!(!launcher.fixture_reserve_traditional("seat0", "death-other"));
        assert!(std::fs::read_dir(root.path().join("recovery"))
            .unwrap()
            .any(|e| e.unwrap().path().extension().is_some_and(|x| x == "json")));
        assert_ne!(cancel.phase(), AttemptCancelPhase::Committed);
    }
}

#[test]
fn fixture_process_death_during_unconfirmed_transfer_keeps_seat_and_record() {
    for field in ["worker_pid", "leader_pid"] {
        let root = tempfile::Builder::new().prefix("i1c-death-in-transfer-").tempdir_in(workspace_target_debug()).unwrap();
        let marker = root.path().join("capability-received");
        let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
        let mut launcher = setup_launcher(root.path(), true);
        launcher.fixture_hold_received_capability(&marker);
        let (request, plan, binding) = build_profile_request(&path, dev, ino);
        let cancel = install_captured_executable(fd, digest);
        let launch = launcher.clone();
        let launch_cancel = cancel.clone();
        let thread = std::thread::spawn(move || launch.fixture_start_pam_session_with_cancel(
            request, plan, SessionExecPlanMode::TrustedProfile, "fixture".into(),
            WorkerSecret::new("fixture".into()), Some(binding), 1, launch_cancel,
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !marker.exists() {
            assert!(std::time::Instant::now() < deadline, "probe did not receive descriptor");
            std::thread::sleep(Duration::from_millis(5));
        }
        kill_fixture_process_from_record(root.path(), field);
        assert_eq!(thread.join().unwrap().unwrap_err(), SessionError::WorkerRecoveryIncomplete, "{field}");
        assert!(!launcher.fixture_reserve_traditional("seat0", "in-transfer-other"));
        assert!(std::fs::read_dir(root.path().join("recovery")).unwrap().any(|e| e.unwrap().path().extension().is_some_and(|x| x == "json")));
        assert_ne!(cancel.phase(), AttemptCancelPhase::Committed);
    }
}
