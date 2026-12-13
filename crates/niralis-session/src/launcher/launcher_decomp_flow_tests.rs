// C0 remediation: flow cases via `begin_login_with_cancel`; cases 6-8 under
// the observing E2 fixture with direct internal-result assertions, ordered
// shutdown, and deadline-bounded control reads.

fn read_ctl_line_bounded(listener: &UnixListener) -> String {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "ctl accept timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("ctl accept failed: {error}"),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line
}

fn install_observe_supervisor(
    h: &mut FlowHarness,
    tag: &str,
) -> (Arc<Mutex<Vec<String>>>, PathBuf) {
    let records = h._dir.path().join(format!("{tag}-records"));
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&records, h._dir.path().join(format!("{tag}.lock")))
            .unwrap(),
    ));
    let events = Arc::new(Mutex::new(Vec::new()));
    h.launcher.supervisor = Arc::new(supervisor_loop::p5_pending_supervisor(
        None,
        records.clone(),
        store,
        Arc::clone(&h.provider),
        h.pid_path.clone(),
        Arc::clone(&events),
        supervisor_loop::PendingFixtureOutcome::ObserveOnly,
    ));
    (events, records)
}

fn count_pre_commit(h: &FlowHarness) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    *h.launcher.test_cancel_hooks.pre_commit.lock().unwrap() = Some(Box::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    }));
    calls
}

fn run_with_ctl_line(
    h: &FlowHarness,
    req: UnauthenticatedLoginRequest,
    cancel: AttemptCancelState,
) -> (Result<StartedSession, SessionError>, String) {
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| read_ctl_line_bounded(&h.listener));
        let res = h.launcher.begin_login_with_cancel(
            req,
            LoginSecret::new("pw".into()),
            &OkFactory,
            cancel,
        );
        (res, reader.join().unwrap())
    })
}

#[test]
fn attempt_registration_active_while_blocked_absent_after_early_exit() {
    let h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    *h.launcher.test_cancel_hooks.post_reserve.lock().unwrap() = Some(Box::new(move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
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
        let registry = &h.launcher.active_attempts;
        let actor = scope.spawn(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("post_reserve barrier reached");
            assert_eq!(fs::read_dir(records_dir).unwrap().count(), 1);
            assert_eq!(
                registry.register(binding_ref, dup_ref.clone()).err(),
                Some(SessionError::WorkerProtocolFailed),
                "duplicate registration must fail while blocked"
            );
            assert_eq!(registry.cancel(binding_ref), CancellationRequest::Accepted);
            assert_eq!(
                registry.cancel(binding_ref),
                CancellationRequest::AlreadyRequested
            );
            assert_eq!(handle.request_cancel(), CancellationRequest::AlreadyRequested);
            let _ = release_tx.send(());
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
    let mut h = setup_flow_harness(
        "divergent_version",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let (events, records) = install_observe_supervisor(&mut h, "c0-p8");
    let pre_commit_calls = count_pre_commit(&h);
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(302, 302).unwrap());
    let (result, ctl_line) = run_with_ctl_line(
        &h,
        sample_request(302, 302, "seat0"),
        cancel.clone(),
    );
    let pid_text = fs::read_to_string(&h.pid_path).unwrap();
    assert_eq!(ctl_line.trim(), format!("divergent_sent {}", pid_text.trim()));
    assert_eq!(result, Err(SessionError::WorkerDiedAndWasRecovered));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(pre_commit_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read_dir(&records).unwrap().count(), 0);
    assert!(pending_reaped(&h.pid_path));
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!("C0 p8: result={result:?} phase={:?} events={events:?}", cancel.phase());
    assert!(has_event(&events, "begin_pending_result=Ok:promoted"));
    assert!(has_event(&events, "begin_pending_transfer_correlated"));
    assert!(has_event(&events, "fixture_totals:begin_pending=1,abort_pending=1,register=0,returns=1"));
    assert!(has_event(&events, "records_permissions_restored"));
}

#[test]
fn p9_started_session_mismatch_aborts_pending() {
    let mut h = setup_flow_harness(
        "started_session_mismatch",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let (events, records) = install_observe_supervisor(&mut h, "c0-p9");
    let pre_commit_calls = count_pre_commit(&h);
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(303, 303).unwrap());
    let (result, ctl_line) = run_with_ctl_line(
        &h,
        sample_request(303, 303, "seat0"),
        cancel.clone(),
    );
    assert!(ctl_line.starts_with("started_sent "), "ACK precedes Started: {ctl_line}");
    assert_eq!(result, Err(SessionError::WorkerProtocolFailed));
    assert_eq!(pre_commit_calls.load(Ordering::SeqCst), 0, "pre_commit not reached");
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(fs::read_dir(&records).unwrap().count(), 0);
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!("C0 p9: result={result:?} phase={:?} events={events:?}", cancel.phase());
    assert!(has_event(&events, "begin_pending_result=Ok:promoted"));
    assert!(
        events
            .iter()
            .any(|e| e.starts_with("abort_pending_result=Ok:") && e.ends_with(":seat0")),
        "the single abort completed at the supervisor boundary: {events:?}"
    );
    assert!(has_event(&events, "fixture_totals:begin_pending=1,abort_pending=1,register=0,returns=1"));
    assert_eq!(h.provider.counters.prepares.load(Ordering::SeqCst), 1);
    assert_eq!(h.provider.counters.proofs.load(Ordering::SeqCst), 1);
    assert_eq!(h.provider.counters.vt_recoveries.load(Ordering::SeqCst), 1);
    assert!(pending_reaped(&h.pid_path));
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn register_failed_common_path_without_uncertainty_preserves_error() {
    let mut h = setup_flow_harness(
        "complete_normal",
        SupervisorFixtureBoundaryMode::AlreadyEmpty,
    );
    let (events, records) = install_observe_supervisor(&mut h, "c0-register");
    h.launcher.fixture_mismatch_registration();
    let pre_commit_calls = count_pre_commit(&h);
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(304, 304).unwrap());
    let result = h.launcher.begin_login_with_cancel(
        sample_request(304, 304, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    assert_eq!(result, Err(SessionError::WorkerProtocolFailed));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(fs::read_dir(&records).unwrap().count(), 1);
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!("C0 register: result={result:?} phase={:?} events={events:?}", cancel.phase());
    assert_eq!(pre_commit_calls.load(Ordering::SeqCst), 1, "pre_commit exactly once");
    assert!(has_event(&events, "register_received:unconfirmed=false"));
    assert!(has_event(&events, "fixture_totals:begin_pending=1,abort_pending=0,register=1,returns=0"));
    assert!(pending_reaped(&h.pid_path));
}
