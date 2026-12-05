#[test]
fn direct_probe_fixture_full_flow_verifies_verity_transfers_fd_commits_and_disposes_local() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("debug")
        .with_test_writer()
        .try_init();
    let target_debug = workspace_target_debug();
    let btrfs_tmp = tempfile::Builder::new()
        .prefix("i1c-verity-")
        .tempdir_in(&target_debug)
        .expect("btrfs tempdir");
    let (exe_path, fd, digest, dev, ino) = create_verity_sleep_executable(btrfs_tmp.path());
    let launcher = setup_launcher(btrfs_tmp.path(), true);
    let (req, plan, conn) = build_profile_request(&exe_path, dev, ino);
    let cancel = install_captured_executable(fd, digest);

    let started = launcher
        .fixture_start_pam_session_with_cancel(
            req,
            plan,
            SessionExecPlanMode::TrustedProfile,
            "fixture".into(),
            WorkerSecret::new("fixture".into()),
            Some(conn),
            1,
            cancel.clone(),
        )
        .expect("direct probe fixture login must succeed");
    assert_eq!(started.username, "fixture-user");
    assert_eq!(cancel.phase(), AttemptCancelPhase::Committed);
    // Local FD was closed/disposed and CommitExec succeeded.
    assert!(cancel
        .dispose_unsent_executable_for_rollback(cancel.identity())
        .is_err());
    assert!(btrfs_tmp.path().join("recovery").exists());
}

#[test]
fn direct_probe_fixture_rejects_verity_mismatch_and_retains_seat_and_record() {
    let target_debug = workspace_target_debug();
    let btrfs_tmp = tempfile::Builder::new()
        .prefix("i1c-verity-bad-")
        .tempdir_in(&target_debug)
        .expect("btrfs tempdir");
    let (exe_path, fd, mut bad_digest, dev, ino) = create_verity_sleep_executable(btrfs_tmp.path());
    bad_digest[0] ^= 0xff;
    let launcher = setup_launcher(btrfs_tmp.path(), true);
    let (req, plan, conn) = build_profile_request(&exe_path, dev, ino);
    let cancel = install_captured_executable(fd, bad_digest);

    let err = launcher
        .fixture_start_pam_session_with_cancel(
            req,
            plan,
            SessionExecPlanMode::TrustedProfile,
            "fixture".into(),
            WorkerSecret::new("fixture".into()),
            Some(conn),
            1,
            cancel.clone(),
        )
        .expect_err("verity mismatch must fail closed");
    assert_eq!(err, SessionError::WorkerRecoveryIncomplete);
    assert_ne!(cancel.phase(), AttemptCancelPhase::Committed);
    // Seat and record must remain retained when remote disposal is unconfirmed.
    assert!(!launcher.fixture_reserve_traditional("seat0", "after-verity-mismatch"));
}

#[test]
fn direct_probe_without_fixture_opt_in_fails_closed_before_transfer() {
    let target_debug = workspace_target_debug();
    let btrfs_tmp = tempfile::Builder::new()
        .prefix("i1c-verity-closed-")
        .tempdir_in(&target_debug)
        .expect("btrfs tempdir");
    let (exe_path, fd, digest, dev, ino) = create_verity_sleep_executable(btrfs_tmp.path());
    let launcher = setup_launcher(btrfs_tmp.path(), false);
    let (req, plan, conn) = build_profile_request(&exe_path, dev, ino);
    let cancel = install_captured_executable(fd, digest);

    let err = launcher
        .fixture_start_pam_session_with_cancel(
            req,
            plan,
            SessionExecPlanMode::TrustedProfile,
            "fixture".into(),
            WorkerSecret::new("fixture".into()),
            Some(conn),
            1,
            cancel.clone(),
        )
        .expect_err("non-opted-in launcher must stay fail-closed");
    assert!(matches!(
        err,
        SessionError::WorkerRecoveryIncomplete | SessionError::WorkerProtocolFailed
    ));
    // Since no FD was transferred, rollback succeeds and seat is freed.
    assert!(launcher.fixture_reserve_traditional("seat0", "after-fail-closed"));
}
