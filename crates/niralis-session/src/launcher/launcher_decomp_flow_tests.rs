// C0 characterization: orchestrator flow cases P1/P8/P9 and the armed-only
// registration failure path. All cases exercise
// `start_worker_with_conversation_cancel_and_handoff` through the public
// launcher entry point with the process fixture worker.

#[test]
fn attempt_registration_active_while_blocked_absent_after_early_exit() {
    let h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    *h.launcher.test_cancel_hooks.post_reserve.lock().unwrap() = Some(Box::new(move || {
        entered_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    }));
    let req = sample_request(301, 301, "seat0");
    let binding = req.connection.clone().unwrap();
    let (cancel, handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(301, 301).unwrap());
    let cancel_copy = cancel.clone();
    let (dup_state, dup_handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(301, 999).unwrap());
    let records_dir = &h.records_dir;
    let binding_ref = &binding;
    let dup_ref = &dup_handle;
    std::thread::scope(|scope| {
        let launcher_ref = &h.launcher;
        let actor = scope.spawn(move || {
            entered_rx.recv().unwrap();
            assert_eq!(fs::read_dir(records_dir).unwrap().count(), 1);
            assert_eq!(
                launcher_ref
                    .active_attempts
                    .register(binding_ref, dup_ref.clone())
                    .err(),
                Some(SessionError::WorkerProtocolFailed),
                "duplicate registration of the live binding must fail while blocked"
            );
            assert_eq!(
                launcher_ref.active_attempts.cancel(binding_ref),
                CancellationRequest::Accepted
            );
            assert_eq!(
                launcher_ref.active_attempts.cancel(binding_ref),
                CancellationRequest::AlreadyRequested
            );
            assert_eq!(handle.request_cancel(), CancellationRequest::AlreadyRequested);
            release_tx.send(()).unwrap();
        });
        let res = h.launcher.begin_login_with_cancel(
            req,
            LoginSecret::new("pw".into()),
            &OkFactory,
            cancel_copy,
        );
        assert_eq!(res, Err(SessionError::LoginCancelled));
        actor.join().unwrap();
    });
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert!(!h.pid_path.exists(), "early exit before spawn creates no worker");
    assert_eq!(fs::read_dir(&h.records_dir).unwrap().count(), 0);
    let guard = h
        .launcher
        .active_attempts
        .register(&binding, dup_handle)
        .expect("registration absent after early exit; new instance registers");
    drop(guard);
    drop(dup_state);
}

#[test]
fn p8_inner_response_error_reaches_terminal_classification() {
    let h = setup_flow_harness(
        "divergent_version",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let pre_commit_calls = Arc::new(AtomicUsize::new(0));
    let pre_commit_ref = Arc::clone(&pre_commit_calls);
    *h.launcher.test_cancel_hooks.pre_commit.lock().unwrap() = Some(Box::new(move || {
        pre_commit_ref.fetch_add(1, Ordering::SeqCst);
    }));
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(302, 302).unwrap());
    let result = h.launcher.begin_login_with_cancel(
        sample_request(302, 302, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    println!(
        "C0 p8: result={result:?} phase={:?} pre_commit={}",
        cancel.phase(),
        pre_commit_calls.load(Ordering::SeqCst)
    );
    assert_eq!(result, Err(SessionError::WorkerDiedAndWasRecovered));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(pre_commit_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read_dir(&h.records_dir).unwrap().count(),
        0,
        "no final pre-commit record remains"
    );
    let pid: u32 = fs::read_to_string(&h.pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
}

#[test]
fn p9_started_session_mismatch_aborts_pending() {
    let h = setup_flow_harness(
        "started_session_mismatch",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let pre_commit_calls = Arc::new(AtomicUsize::new(0));
    let pre_commit_ref = Arc::clone(&pre_commit_calls);
    *h.launcher.test_cancel_hooks.pre_commit.lock().unwrap() = Some(Box::new(move || {
        pre_commit_ref.fetch_add(1, Ordering::SeqCst);
    }));
    let req = sample_request(303, 303, "seat0");
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(303, 303).unwrap());
    let cancel_copy = cancel.clone();
    let result = std::thread::scope(|scope| {
        let listener = &h.listener;
        let reader = scope.spawn(move || {
            let line = read_ctl_line(listener);
            assert!(
                line.starts_with("started_sent "),
                "fixture emitted Started only after the scope ACK: {line}"
            );
        });
        let res = h.launcher.begin_login_with_cancel(
            req,
            LoginSecret::new("pw".into()),
            &OkFactory,
            cancel_copy,
        );
        reader.join().unwrap();
        res
    });
    println!(
        "C0 p9: result={result:?} phase={:?} pre_commit={} prepares={} proofs={} vt_recoveries={}",
        cancel.phase(),
        pre_commit_calls.load(Ordering::SeqCst),
        h.provider.counters.prepares.load(Ordering::SeqCst),
        h.provider.counters.proofs.load(Ordering::SeqCst),
        h.provider.counters.vt_recoveries.load(Ordering::SeqCst),
    );
    assert_eq!(result, Err(SessionError::WorkerProtocolFailed));
    assert_eq!(
        pre_commit_calls.load(Ordering::SeqCst),
        0,
        "validation rejects before pre_commit; no Register is attempted"
    );
    assert_eq!(
        cancel.phase(),
        AttemptCancelPhase::RecoveryFailed,
        "recovery is determined (rollback completed, uncancelled failure phase)"
    );
    assert!(h.provider.counters.prepares.load(Ordering::SeqCst) >= 1);
    assert!(h.provider.counters.proofs.load(Ordering::SeqCst) >= 1);
    assert!(h.provider.counters.vt_recoveries.load(Ordering::SeqCst) >= 1);
    assert_eq!(fs::read_dir(&h.records_dir).unwrap().count(), 0);
    let pid: u32 = fs::read_to_string(&h.pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn register_failed_common_path_without_uncertainty_preserves_error() {
    let mut h = setup_flow_harness(
        "complete_normal",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    h.launcher.fixture_mismatch_registration();
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(304, 304).unwrap());
    let result = h.launcher.begin_login_with_cancel(
        sample_request(304, 304, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let remaining = fs::read_dir(&h.records_dir).unwrap().count();
    println!(
        "C0 register failed: result={result:?} phase={:?} remaining={remaining}",
        cancel.phase()
    );
    assert_eq!(result, Err(SessionError::WorkerProtocolFailed));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(
        remaining, 1,
        "failed registration leaves the pre-commit record in place"
    );
    let pid: u32 = fs::read_to_string(&h.pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
}
