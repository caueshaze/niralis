use super::*;

fn fixture_state(
    store: Arc<Mutex<PreCommitRuntimeStore>>,
    provider: Arc<SupervisorFixtureRecoveryProvider>,
) -> SupervisorLoopState {
    SupervisorLoopState::new(
        SeatRegistry::default(),
        provider,
        Arc::new(LinuxRecoveryAdminHost),
        None,
        Some(store),
    )
}

fn fixture_supervisor(
    sender: mpsc::Sender<WorkerSupervisorMessage>,
    join: thread::JoinHandle<()>,
) -> WorkerSupervisor {
    WorkerSupervisor {
        sender,
        join: Mutex::new(Some(join)),
        retained_capability_cleanup: Mutex::new(Vec::new()),
        unresolved_cleanup: Mutex::new(Vec::new()),
        unsent_cleanup_authorities: Mutex::new(Vec::new()),
    }
}

#[cfg(test)]
pub(in crate::launcher) fn p4_error_supervisor(
    cancel: crate::AttemptCancelHandle,
    records: std::path::PathBuf,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
) -> WorkerSupervisor {
    use std::os::unix::fs::PermissionsExt;
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut state = fixture_state(
            store,
            Arc::new(SupervisorFixtureRecoveryProvider::successful()),
        );
        while let Ok(message) = receiver.recv() {
            if matches!(message, WorkerSupervisorMessage::Shutdown) {
                break;
            }
            if matches!(message, WorkerSupervisorMessage::BeginPending { .. }) {
                assert_eq!(
                    cancel.request_cancel(),
                    crate::CancellationRequest::Accepted
                );
                // Actual rejection path: discovery authority changes while admission is in flight.
                state.admission.block_for_logind_owner_change();
                // Actual rollback I/O failure, only within the temporary fixture directory.
                fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
            }
            state.handle_message(message);
        }
        fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
    });
    fixture_supervisor(sender, join)
}

fn record_event(events: &Arc<Mutex<Vec<String>>>, event: impl Into<String>) {
    events.lock().unwrap().push(event.into());
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::launcher) enum PendingFixtureOutcome {
    RefuseRollbackCompleted,
    RefuseRollbackFailed,
    NoResponse,
    ObserveOnly,
}

/// E2 fixture (remediation): delegates to the real supervisor handling and
/// records real internal results before forwarding replies, so receipt,
/// completion and returns differ and nothing is simulated. Refusals block
/// discovery first; `NoResponse` correlates the promoted pending/transfer,
/// then closes only the caller channel. Shutdown restores permissions with
/// verification recorded, so the harness TempDir removes cleanly.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(in crate::launcher) fn p5_pending_supervisor(
    cancel: Option<crate::AttemptCancelHandle>,
    records: std::path::PathBuf,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
    provider: Arc<SupervisorFixtureRecoveryProvider>,
    worker_started_marker: std::path::PathBuf,
    events: Arc<Mutex<Vec<String>>>,
    outcome: PendingFixtureOutcome,
) -> WorkerSupervisor {
    use std::os::unix::fs::PermissionsExt;
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        use PendingFixtureOutcome::*;
        use WorkerSupervisorMessage as Msg;
        let mut state = fixture_state(store, provider);
        let (mut begin_pending_total, mut abort_pending_total) = (0, 0);
        let (mut register_total, mut return_total) = (0, 0);
        while let Ok(message) = receiver.recv() {
            if matches!(message, Msg::Shutdown) {
                break;
            }
            if let Msg::BeginPending { lease, worker_pid, launcher_pid, session, child, result } = message {
                begin_pending_total += 1;
                record_event(&events, "begin_pending_received");
                let expected_lifecycle = lease.lifecycle_id().to_owned();
                let expected_seat = lease.seat().to_owned();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !worker_started_marker.exists() && std::time::Instant::now() < deadline {
                    thread::sleep(std::time::Duration::from_millis(1));
                }
                assert!(worker_started_marker.exists(), "worker started marker");
                record_event(&events, "worker_started");
                if let Some(handle) = &cancel {
                    assert_eq!(handle.request_cancel(), crate::CancellationRequest::Accepted);
                    record_event(&events, "cancel_requested");
                }
                if matches!(outcome, RefuseRollbackCompleted | RefuseRollbackFailed) {
                    state.admission.block_for_logind_owner_change();
                    record_event(&events, "discovery_blocked");
                    if outcome == RefuseRollbackFailed {
                        fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
                        record_event(&events, "records_readonly");
                    }
                }
                let (obs_tx, obs_rx) = mpsc::channel();
                state.handle_message(Msg::BeginPending { lease, worker_pid, launcher_pid, session, child, result: obs_tx });
                match obs_rx.recv() {
                    Ok(observed) => {
                        match &observed {
                            Ok(transfer) => {
                                record_event(&events, "begin_pending_result=Ok:promoted");
                                let slot_ok = transfer.lock().map(|g| g.as_ref().is_some_and(|l| l.lifecycle_id() == expected_lifecycle && l.seat() == expected_seat)).unwrap_or(false);
                                let promoted = state.pending.iter().any(|e| e.record.lifecycle_id == expected_lifecycle && e.record.seat == expected_seat && e.record.worker_pid == worker_pid);
                                record_event(&events, if slot_ok && promoted { "begin_pending_transfer_correlated" } else { "begin_pending_transfer_mismatch" });
                            }
                            Err((error, outcome)) => record_event(&events, format!("begin_pending_result=Err:{error:?}:{outcome:?}")),
                        }
                        if outcome == NoResponse {
                            record_event(&events, "caller_reply_suppressed");
                            drop(result);
                        } else {
                            let _ = result.send(observed);
                        }
                    }
                    Err(_) => {
                        record_event(&events, "begin_pending_result=disconnected");
                        drop(result);
                    }
                }
                continue;
            }
            if let Msg::AbortPending { lease, expected_clean, worker_exit_status, result } = message {
                abort_pending_total += 1;
                return_total += 1;
                let lc = lease.lifecycle_id().to_owned();
                let seat = lease.seat().to_owned();
                let (obs_tx, obs_rx) = mpsc::channel();
                state.handle_message(Msg::AbortPending { lease, expected_clean, worker_exit_status, result: obs_tx });
                match obs_rx.recv() {
                    Ok(observed) => {
                        record_event(&events, match &observed { Ok(()) => format!("abort_pending_result=Ok:{lc}:{seat}"), Err(error) => format!("abort_pending_result=Err:{error:?}:{lc}:{seat}") });
                        let _ = result.send(observed);
                    }
                    Err(_) => record_event(&events, "abort_pending_result=disconnected"),
                }
                continue;
            }
            if let Msg::Register { capability_unconfirmed, .. } = &message {
                register_total += 1;
                record_event(&events, format!("register_received:unconfirmed={capability_unconfirmed}"));
                state.handle_message(message);
                continue;
            }
            if matches!(message, Msg::CancelAdmission { .. } | Msg::CancelAdmissionSync { .. } | Msg::AbortPendingTracked { .. }) {
                return_total += 1;
            }
            state.handle_message(message);
        }
        let restored = fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).is_ok() && fs::metadata(&records).map(|m| m.permissions().mode() & 0o777 == 0o700).unwrap_or(false);
        record_event(&events, if restored { "records_permissions_restored" } else { "records_permissions_restore_failed" });
        record_event(&events, format!("fixture_totals:begin_pending={begin_pending_total},abort_pending={abort_pending_total},register={register_total},returns={return_total}"));
    });
    fixture_supervisor(sender, join)
}

pub(in crate::launcher) fn p4_cancel_reserve_supervisor(
    cancel: crate::AttemptCancelHandle,
    store: Arc<Mutex<PreCommitRuntimeStore>>,
) -> WorkerSupervisor {
    let (sender, receiver) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut state = fixture_state(store, Arc::new(SupervisorFixtureRecoveryProvider::successful()));
        while let Ok(message) = receiver.recv() {
            if matches!(message, WorkerSupervisorMessage::Shutdown) {
                break;
            }
            if matches!(message, WorkerSupervisorMessage::ReserveSeat { .. }) {
                assert_eq!(
                    cancel.request_cancel(),
                    crate::CancellationRequest::Accepted
                );
            }
            state.handle_message(message);
        }
    });
    fixture_supervisor(sender, join)
}
