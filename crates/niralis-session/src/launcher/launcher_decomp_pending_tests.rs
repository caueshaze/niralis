// C0 characterization (E2): the four real `BeginPending` outcomes reached
// through the orchestrator with the interceptor fixture in
// `supervisor_loop/cancellation_fixtures.rs`. No outcome is simulated by a
// constant return; refusal and rollback are produced by the supervisor loop.

fn pending_fixture_harness(
    cancel: Option<crate::AttemptCancelHandle>,
    outcome: supervisor_loop::PendingFixtureOutcome,
    tag: &str,
) -> (FlowHarness, Arc<Mutex<Vec<String>>>, PathBuf) {
    let mut h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let records = h._dir.path().join(format!("{tag}-records"));
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&records, h._dir.path().join(format!("{tag}.lock")))
            .unwrap(),
    ));
    let events = Arc::new(Mutex::new(Vec::new()));
    h.launcher.supervisor = Arc::new(supervisor_loop::p5_pending_supervisor(
        cancel,
        records.clone(),
        store,
        h.pid_path.clone(),
        Arc::clone(&events),
        outcome,
    ));
    (h, events, records)
}

fn pending_events(events: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    events.lock().unwrap().clone()
}

fn pending_reaped(pid_path: &Path) -> bool {
    let pid: u32 = fs::read_to_string(pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    !PathBuf::from(format!("/proc/{pid}")).exists()
}

#[test]
fn pending_refusal_rollback_completed_releases_cancelled() {
    let (cancel, handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(201, 201).unwrap());
    let (h, events, records) = pending_fixture_harness(
        Some(handle),
        supervisor_loop::PendingFixtureOutcome::RefuseRollbackCompleted,
        "c0-pending-completed-cancelled",
    );
    let result = h.launcher.begin_login_with_cancel(
        sample_request(201, 201, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let events = pending_events(&events);
    let remaining = fs::read_dir(&records).unwrap().count();
    println!(
        "C0 pending completed cancelled: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_eq!(
        events.iter().filter(|e| *e == "begin_pending_received").count(),
        1
    );
    assert!(events.iter().any(|e| e == "worker_started"));
    assert!(events.iter().any(|e| e == "cancel_requested"));
    assert!(events.iter().any(|e| e == "discovery_blocked"));
    assert!(!events.iter().any(|e| e == "records_readonly"));
    assert_eq!(result, Err(SessionError::LoginCancelled));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert_eq!(remaining, 0, "successful rollback removes the pre-commit record");
    assert!(pending_reaped(&h.pid_path), "worker reaped by the flush path");
}

#[test]
fn pending_refusal_rollback_completed_preserves_error_without_cancel() {
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(202, 202).unwrap());
    let (h, events, records) = pending_fixture_harness(
        None,
        supervisor_loop::PendingFixtureOutcome::RefuseRollbackCompleted,
        "c0-pending-completed-uncancelled",
    );
    let result = h.launcher.begin_login_with_cancel(
        sample_request(202, 202, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let events = pending_events(&events);
    let remaining = fs::read_dir(&records).unwrap().count();
    println!(
        "C0 pending completed uncancelled: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_eq!(
        events.iter().filter(|e| *e == "begin_pending_received").count(),
        1
    );
    assert!(!events.iter().any(|e| e == "cancel_requested"));
    assert_eq!(result, Err(SessionError::SessionSeatUnavailable));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(remaining, 0, "rollback completed despite the preserved error");
    assert!(pending_reaped(&h.pid_path));
}

#[test]
fn pending_refusal_rollback_failed_retains_registration() {
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(203, 203).unwrap());
    let (h, events, records) = pending_fixture_harness(
        None,
        supervisor_loop::PendingFixtureOutcome::RefuseRollbackFailed,
        "c0-pending-failed",
    );
    let result = h.launcher.begin_login_with_cancel(
        sample_request(203, 203, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let events = pending_events(&events);
    let remaining = fs::read_dir(&records).unwrap().count();
    println!(
        "C0 pending failed: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_eq!(
        events.iter().filter(|e| *e == "begin_pending_received").count(),
        1
    );
    assert!(events.iter().any(|e| e == "records_readonly"));
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(remaining, 1, "failed rollback retains the durable record");
    assert!(pending_reaped(&h.pid_path));
}

#[test]
fn pending_no_response_is_indeterminate() {
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(204, 204).unwrap());
    let (h, events, records) = pending_fixture_harness(
        None,
        supervisor_loop::PendingFixtureOutcome::NoResponse,
        "c0-pending-no-response",
    );
    let result = h.launcher.begin_login_with_cancel(
        sample_request(204, 204, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    let events = pending_events(&events);
    let remaining = fs::read_dir(&records).unwrap().count();
    println!(
        "C0 pending no-response: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_eq!(
        events.iter().filter(|e| *e == "begin_pending_received").count(),
        1
    );
    assert!(
        events
            .iter()
            .any(|e| e == "begin_pending_processed_without_reply"),
        "supervisor processed the message; only the caller reply was suppressed"
    );
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    assert_eq!(
        remaining, 1,
        "residual possession: promoted pending and its pre-commit record stay with the supervisor"
    );
    assert!(pending_reaped(&h.pid_path));
}
