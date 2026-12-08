#[test]
fn without_transfer_authorization_the_handler_still_rolls_back_and_frees_the_seat() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let (response, state) = run(&env, &launcher, false, |_| {});
    assert_eq!(response, crate::handler::login::session_unavailable());
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    assert!(launcher.fixture_reserve_traditional("seat0", "after-closed-gate"));
}

#[test]
fn launcher_transfer_gate_stays_closed_without_its_own_fixture_opt_in() {
    let env = strict_env();
    let t = target_debug();
    let launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: t.join("fixture-full-worker"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: t.join("niralis-session-probe"),
            timeout: Duration::from_secs(10),
            worker_environment: vec![
                ("NIRALIS_FULL_WORKER_FIXTURE_MODE".into(), "profile-probe".into()),
                ("NIRALIS_I1C_FIXTURE_ALLOW_PROBE_CAPABILITY".into(), "1".into()),
            ],
            recovery_dir: env.root.path().join("recovery"),
            recovery_lock: env.root.path().join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .unwrap();
    launcher.seal_legacy_profile_admission().unwrap();
    let (response, state) = run(&env, &launcher, true, |_| {});
    assert!(!matches!(response, NiralisResponse::LoginOk { .. }), "{response:?}");
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    // Rejected before any worker spawn/transfer: the single reservation is released.
    assert!(launcher.fixture_reserve_traditional("seat0", "after-closed-launcher-gate"));
}

#[test]
fn lost_registration_reply_retains_the_single_reservation() {
    let env = strict_env();
    let launcher = launcher(&env, |l| l.fixture_drop_registration_reply());
    let (response, state) = run(&env, &launcher, true, |_| {});
    assert!(!matches!(response, NiralisResponse::LoginOk { .. }));
    assert_ne!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(!launcher.fixture_reserve_traditional("seat0", "after-lost-reply"));
}

#[test]
fn cancel_after_transfer_before_registration_rolls_back_and_frees_seat() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let (tx, rx) = std::sync::mpsc::channel::<niralis_session::AttemptCancelState>();
    let slot = std::sync::Arc::new(std::sync::Mutex::new(rx));
    let hook_slot = slot.clone();
    launcher.fixture_on_before_registration(Box::new(move || {
        let state = hook_slot
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        state.request_cancel();
    }));
    let (response, state) = run(&env, &launcher, true, |s| tx.send(s.clone()).unwrap());
    assert!(!matches!(response, NiralisResponse::LoginOk { .. }));
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(launcher.fixture_reserve_traditional("seat0", "after-cancel-rollback"));
}

#[test]
fn cancel_after_transfer_before_started_rolls_back_and_frees_seat() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let (tx, rx) = std::sync::mpsc::channel::<niralis_session::AttemptCancelState>();
    let slot = std::sync::Arc::new(std::sync::Mutex::new(rx));
    let hook_slot = slot.clone();
    launcher.fixture_on_after_transfer(Box::new(move || {
        let state = hook_slot
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        state.request_cancel();
    }));
    let (response, state) = run(&env, &launcher, true, |s| tx.send(s.clone()).unwrap());
    assert!(!matches!(response, NiralisResponse::LoginOk { .. }));
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(launcher.fixture_reserve_traditional("seat0", "after-transfer-cancel"));
}

#[test]
fn mismatch_registration_after_commit_retains_the_single_reservation() {
    let env = strict_env();
    let launcher = launcher(&env, |l| l.fixture_mismatch_registration());
    let (response, state) = run(&env, &launcher, true, |_| {});
    assert!(!matches!(response, NiralisResponse::LoginOk { .. }));
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    assert_ne!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(!launcher.fixture_reserve_traditional("seat0", "after-mismatch-reg"));
}

#[test]
fn cancel_before_handoff_releases_without_launcher_effects() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let (response, state) = run(&env, &launcher, true, |s| {
        s.request_cancel();
    });
    assert_eq!(response, crate::handler::login::session_unavailable());
    assert_ne!(state.phase(), AttemptCancelPhase::Committed);
    assert!(launcher.fixture_reserve_traditional("seat0", "after-precancel"));
}
