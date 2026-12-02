use super::*;
use std::os::unix::fs::PermissionsExt;

fn setup() -> (
    tempfile::TempDir,
    Arc<Mutex<PreCommitRuntimeStore>>,
    SupervisorLoopState,
) {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap(),
    ));
    let state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        Arc::new(LinuxRecoveryAdminHost),
        None,
        Some(store.clone()),
    );
    (root, store, state)
}

#[test]
fn reserve_before_effect_is_explicit_and_does_not_retain_lease() {
    let (_root, _store, mut state) = setup();
    assert!(matches!(
        state.reserve_seat(String::new(), "a".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    assert!(state.retained_reservations.is_empty());
}

#[test]
fn reserve_store_failure_before_write_retains_seat_and_capability() {
    let (root, _store, mut state) = setup();
    let records = root.path().join("records");
    fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
    let result = state.reserve_seat("seat0".into(), "before-write".into());
    fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Err(ReserveFailure::Indeterminate)));
    assert_eq!(state.retained_reservations.len(), 1);
    assert!(matches!(
        state.reserve_seat("seat0".into(), "retry".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    assert_eq!(fs::read_dir(records).unwrap().count(), 0);
}

#[test]
fn reserve_error_after_rename_retains_seat_and_visible_record() {
    let (root, store, mut state) = setup();
    store.lock().unwrap().fail_after_reserved_rename = true;
    assert!(matches!(
        state.reserve_seat("seat0".into(), "after-rename".into()),
        Err(ReserveFailure::Indeterminate)
    ));
    assert_eq!(state.retained_reservations.len(), 1);
    assert!(matches!(
        state.reserve_seat("seat0".into(), "retry".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    assert!(root.path().join("records/after-rename.json").exists());
}

#[test]
fn unanswered_reservation_retains_transfer_and_seat() {
    let (root, _store, mut state) = setup();
    let (tx, rx) = mpsc::channel();
    drop(rx);
    state.handle_message(WorkerSupervisorMessage::ReserveSeat {
        capability_attempt: false,
        seat: "seat0".into(),
        lifecycle_id: "lost-reply".into(),
        result: tx,
    });
    assert_eq!(state.reservation_transfers.len(), 1);
    assert!(state.reservation_transfers[0].lock().unwrap().is_some());
    assert!(matches!(
        state.reserve_seat("seat0".into(), "retry".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    assert!(root.path().join("records/lost-reply.json").exists());
}

#[test]
fn confirmed_rollback_releases_reservation() {
    let (root, _store, mut state) = setup();
    let lease = state
        .reserve_seat("seat0".into(), "rollback".into())
        .unwrap();
    assert_eq!(
        state.rollback_or_retain(lease),
        crate::RecoveryOutcome::Completed
    );
    assert!(state.admission.is_free("seat0"));
    assert!(state.retained_reservations.is_empty());
    assert_eq!(
        fs::read_dir(root.path().join("records")).unwrap().count(),
        0
    );
}

#[test]
fn queued_reservation_reply_dropped_after_send_keeps_capability() {
    let (root, _store, mut state) = setup();
    let (tx, rx) = mpsc::channel();
    state.handle_message(WorkerSupervisorMessage::ReserveSeat {
        capability_attempt: false,
        seat: "seat0".into(),
        lifecycle_id: "queued-reply".into(),
        result: tx,
    });
    drop(rx);
    assert!(state.reservation_transfers[0].lock().unwrap().is_some());
    assert!(matches!(
        state.reserve_seat("seat0".into(), "retry".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    assert!(root.path().join("records/queued-reply.json").exists());
}

#[test]
fn pending_reply_lost_after_promotion_keeps_capability() {
    let (root, _store, mut state) = setup();
    let lease = state
        .reserve_seat("seat0".into(), "lost-pending".into())
        .unwrap();
    let child = Arc::new(Mutex::new(
        std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap(),
    ));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture".into(),
        session: niralis_protocol::SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: niralis_protocol::SessionKind::Wayland,
        },
    };
    let (tx, rx) = mpsc::channel();
    state.handle_message(WorkerSupervisorMessage::BeginPending {
        lease,
        worker_pid: pid,
        launcher_pid: std::process::id(),
        session,
        child: child.clone(),
        result: tx,
    });
    drop(rx);
    assert_eq!(state.pending_transfers.len(), 1);
    assert!(state.pending_transfers[0].lock().unwrap().is_some());
    assert_eq!(state.pending.len(), 1);
    assert!(root.path().join("records/lost-pending.json").exists());
    let mut child = child.lock().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn failed_rollback_retains_capability_and_record() {
    let (root, _store, mut state) = setup();
    let lease = state
        .reserve_seat("seat0".into(), "failed-rollback".into())
        .unwrap();
    let records = root.path().join("records");
    fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
    let outcome = state.rollback_or_retain(lease);
    fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(outcome, crate::RecoveryOutcome::Failed);
    assert_eq!(state.retained_reservations.len(), 1);
    assert!(records.join("failed-rollback.json").exists());
    assert!(matches!(
        state.reserve_seat("seat0".into(), "retry".into()),
        Err(ReserveFailure::NoEffects(_))
    ));
    let mut held = state.retained_reservations.pop().unwrap();
    state.admission.cancel_retained(&mut held).unwrap();
    assert!(!records.join("failed-rollback.json").exists());
    assert!(state.reserve_seat("seat0".into(), "retry".into()).is_ok());
}
