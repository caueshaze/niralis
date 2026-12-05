#[test]
fn cancel_after_transfer_before_supervisor_registration_retains_seat_and_record() {
    use niralis_session::CancellationRequest;
    use std::sync::mpsc;
    let root = tempfile::Builder::new()
        .prefix("i1c-cancel-window-")
        .tempdir_in(workspace_target_debug())
        .unwrap();
    let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
    let launcher = setup_launcher(root.path(), true);
    let (request, plan, binding) = build_profile_request(&path, dev, ino);
    let cancel = install_captured_executable(fd, digest);
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    launcher.fixture_on_before_registration(Box::new(move || {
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
    assert_eq!(cancel.request_cancel(), CancellationRequest::Accepted);
    resume_tx.send(()).unwrap();
    assert_eq!(
        thread.join().unwrap().unwrap_err(),
        SessionError::WorkerRecoveryIncomplete
    );
    assert!(!launcher.fixture_reserve_traditional("seat0", "cancel-window-other"));
    assert!(std::fs::read_dir(root.path().join("recovery"))
        .unwrap()
        .next()
        .is_some());
    assert_ne!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
}

#[test]
fn cancel_after_supervisor_registration_does_not_resurrect_or_release_attempt() {
    use niralis_session::CancellationRequest;
    use std::sync::mpsc;
    let root = tempfile::Builder::new()
        .prefix("i1c-after-register-")
        .tempdir_in(workspace_target_debug())
        .unwrap();
    let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
    let launcher = setup_launcher(root.path(), true);
    let (request, plan, binding) = build_profile_request(&path, dev, ino);
    let cancel = install_captured_executable(fd, digest);
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    launcher.fixture_on_after_registration(Box::new(move || {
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
    assert_eq!(
        cancel.request_cancel(),
        CancellationRequest::RejectedCommitted
    );
    assert!(!launcher.fixture_reserve_traditional("seat0", "registered-other"));
    resume_tx.send(()).unwrap();
    thread.join().unwrap().unwrap();
    assert_eq!(cancel.phase(), AttemptCancelPhase::Committed);
}

#[test]
fn lost_registration_reply_after_persistence_cannot_release_or_restart_seat() {
    let root = tempfile::Builder::new().prefix("i1c-lost-reply-").tempdir_in(workspace_target_debug()).unwrap();
    let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
    let mut launcher = setup_launcher(root.path(), true);
    launcher.fixture_drop_registration_reply();
    let (request, plan, binding) = build_profile_request(&path, dev, ino);
    let cancel = install_captured_executable(fd, digest);
    let result = launcher.fixture_start_pam_session_with_cancel(request, plan, SessionExecPlanMode::TrustedProfile,
        "fixture".into(), WorkerSecret::new("fixture".into()), Some(binding), 1, cancel.clone());
    assert_eq!(result.unwrap_err(), SessionError::WorkerRecoveryIncomplete);
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    assert!(!launcher.fixture_reserve_traditional("seat0", "lost-reply-other"));
    assert!(std::fs::read_dir(root.path().join("recovery")).unwrap().any(|e| e.unwrap().path().extension().is_some_and(|x| x == "json")));
}

#[test]
fn registration_identity_failure_retains_admission_authority_and_record() {
    let root = tempfile::Builder::new().prefix("i1c-registration-mismatch-").tempdir_in(workspace_target_debug()).unwrap();
    let (path, fd, digest, dev, ino) = create_verity_sleep_executable(root.path());
    let mut launcher = setup_launcher(root.path(), true);
    launcher.fixture_mismatch_registration();
    let (request, plan, binding) = build_profile_request(&path, dev, ino);
    let cancel = install_captured_executable(fd, digest);
    let result = launcher.fixture_start_pam_session_with_cancel(request, plan, SessionExecPlanMode::TrustedProfile,
        "fixture".into(), WorkerSecret::new("fixture".into()), Some(binding), 1, cancel.clone());
    assert_eq!(result.unwrap_err(), SessionError::WorkerRecoveryIncomplete);
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    assert!(!launcher.fixture_reserve_traditional("seat0", "mismatch-other"));
    assert!(std::fs::read_dir(root.path().join("recovery")).unwrap().any(|e| e.unwrap().path().extension().is_some_and(|x| x == "json")));    drop(launcher);
    let restarted = setup_launcher(root.path(), true);
    assert!(!restarted.fixture_reserve_traditional("seat0", "after-restart"));
}
