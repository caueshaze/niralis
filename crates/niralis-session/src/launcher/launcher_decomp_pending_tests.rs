// C0 characterization (E2, remediation): the four real `BeginPending`
// outcomes through the orchestrator with the interceptor fixture in
// `supervisor_loop/cancellation_fixtures.rs`. The fixture records the real
// internal result before forwarding/suppressing the reply; every case ends
// with an ordered supervisor shutdown (join propagated, permissions restored
// and verified) while the harness TempDir is still alive, so drop order in
// the historical harness cannot leave residue. Retention assertions are made
// during the attempt, before that cleanup.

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
        Arc::clone(&h.provider),
        h.pid_path.clone(),
        Arc::clone(&events),
        outcome,
    ));
    (h, events, records)
}

fn pending_events(events: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    events.lock().unwrap().clone()
}

fn has_event(events: &[String], expected: &str) -> bool {
    events.iter().any(|e| e == expected)
}

fn pending_reaped(pid_path: &Path) -> bool {
    let pid: u32 = fs::read_to_string(pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    !PathBuf::from(format!("/proc/{pid}")).exists()
}

/// Ordered local finalization: shutdown the fixture supervisor and propagate
/// its join result. The fixture thread restores directory permissions with
/// verification before ending, recorded in `events` for assertion here.
fn finish_fixture_supervisor(h: &FlowHarness) {
    let supervisor = Arc::clone(&h.launcher.supervisor);
    let _ = supervisor.sender.send(WorkerSupervisorMessage::Shutdown);
    let joined = supervisor
        .join
        .lock()
        .unwrap()
        .take()
        .map(|handle| handle.join());
    assert!(
        matches!(joined, Some(Ok(()))),
        "fixture supervisor thread must join cleanly: {joined:?}"
    );
}

fn assert_fixture_finished(events: &[String]) {
    assert!(
        events.iter().any(|e| e == "records_permissions_restored"),
        "permissions restored and verified before thread end: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e == "fixture_totals:begin_pending=1,abort_pending=0,register=0,returns=0"),
        "exactly one BeginPending and no additional returns: {events:?}"
    );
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
    let remaining = fs::read_dir(&records).unwrap().count();
    assert_eq!(result, Err(SessionError::LoginCancelled));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert_eq!(remaining, 0, "successful rollback removes the pre-commit record");
    assert!(pending_reaped(&h.pid_path), "worker reaped by the flush path");
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!(
        "C0 pending completed cancelled: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_finish_events(&events, "begin_pending_result=Err:SessionSeatUnavailable:Completed");
    assert!(events.iter().any(|e| e == "cancel_requested"));
    assert!(events.iter().any(|e| e == "discovery_blocked"));
    assert!(!events.iter().any(|e| e == "records_readonly"));
}

fn assert_finish_events(events: &[String], expected_result: &str) {
    assert_eq!(
        events.iter().filter(|e| *e == "begin_pending_received").count(),
        1
    );
    assert!(events.iter().any(|e| e == "worker_started"));
    assert!(
        events.iter().any(|e| e == expected_result),
        "real internal result observed by the fixture: {events:?}"
    );
    assert_fixture_finished(events);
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
    let remaining = fs::read_dir(&records).unwrap().count();
    assert_eq!(result, Err(SessionError::SessionSeatUnavailable));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert_eq!(remaining, 0, "rollback completed despite the preserved error");
    assert!(pending_reaped(&h.pid_path));
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!(
        "C0 pending completed uncancelled: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_finish_events(&events, "begin_pending_result=Err:SessionSeatUnavailable:Completed");
    assert!(!events.iter().any(|e| e == "cancel_requested"));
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
    let remaining = fs::read_dir(&records).unwrap().count();
    assert_eq!(remaining, 1, "failed rollback retains the durable record");
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
    assert!(pending_reaped(&h.pid_path));
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!(
        "C0 pending failed: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_finish_events(&events, "begin_pending_result=Err:SessionSeatUnavailable:Failed");
    assert!(events.iter().any(|e| e == "records_readonly"));
    assert_eq!(
        fs::read_dir(&records).unwrap().count(),
        1,
        "verified permission restore does not delete the retained record"
    );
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
    let remaining = fs::read_dir(&records).unwrap().count();
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    assert_eq!(
        remaining, 1,
        "residual possession: promoted pending and its pre-commit record stay with the supervisor"
    );
    assert!(pending_reaped(&h.pid_path));
    finish_fixture_supervisor(&h);
    let events = pending_events(&events);
    println!(
        "C0 pending no-response: result={result:?} phase={:?} remaining={remaining} events={events:?}",
        cancel.phase()
    );
    assert_finish_events(&events, "begin_pending_result=Ok:promoted");
    assert!(
        events.iter().any(|e| e == "begin_pending_transfer_correlated"),
        "fixture observed Ok and correlated pending+transfer to the worker: {events:?}"
    );
    assert!(!events.iter().any(|e| e == "begin_pending_transfer_mismatch"));
    assert!(
        events.iter().any(|e| e == "caller_reply_suppressed"),
        "only the caller reply was suppressed after the Ok was observed: {events:?}"
    );
}
