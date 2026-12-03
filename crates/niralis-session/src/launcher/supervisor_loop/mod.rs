use super::*;
use crate::launcher::recovery_admin_host::{LinuxRecoveryAdminHost, RecoveryAdminHostRef};

mod construction;
mod messages;
mod pending;
mod pending_persistence;
mod release;
mod release_recovery;
mod reservation;
mod running;
mod running_control;
pub(super) mod support;
mod terminal_vt;
use running::RunningRegistration;
use support::*;
mod admin;
mod admin_finalization;
mod admin_support;
pub(super) mod admission;
#[cfg(test)]
mod admission_tests;
use admission::{RecoveryAdmissionState, SeatRegistry};
use tracing::info;

pub(super) use reservation::{PendingTransfer, ReservationTransfer, ReserveFailure};

pub(super) struct SupervisorLoopState {
    children: Vec<SupervisedWorker>,
    pending: Vec<PendingWorkerLifecycle>,
    retained_reservations: Vec<admission::AdmissionRollbackLease>,
    cleanup_results:
        std::collections::BTreeMap<admission::PendingCleanupIdentity, Result<(), SessionError>>,
    reservation_transfers: Vec<ReservationTransfer>,
    profile_requests: std::collections::BTreeMap<String, (crate::profile_supervisor_candidate::AttemptBinding, crate::profile_supervisor_candidate::ProfileReservationOutcome)>,
    // Held across durable reservation and any indeterminate result. This
    // blocks registration, reload, resolution and verified recapture globally.
    profile_capture_fences: std::collections::BTreeMap<String, niralis_discovery::ProfileCaptureFence>,
    pending_transfers: Vec<PendingTransfer>,
    quarantined: Vec<SupervisorSessionRecoveryRecord>,
    admission: SeatRegistry,
    recovery_provider: Arc<dyn SupervisorRecoveryProvider>,
    recovery_admin_host: RecoveryAdminHostRef,
    ledger: Option<Arc<Mutex<PersistentRecoveryLedger>>>,
    precommit_store: Option<Arc<Mutex<PreCommitRuntimeStore>>>,
    last_seat_rescan: Instant,
}

impl SupervisorLoopState {
    fn run(mut self, receiver: mpsc::Receiver<WorkerSupervisorMessage>) {
        loop {
            match receiver.recv_timeout(Duration::from_millis(25)) {
                Ok(WorkerSupervisorMessage::Shutdown) => {
                    shutdown_workers(&mut self.children);
                    break;
                }
                Ok(message) => self.handle_message(message),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    shutdown_workers(&mut self.children);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if self.last_seat_rescan.elapsed() >= Duration::from_secs(1) {
                self.reconcile_logind_seats();
                self.last_seat_rescan = Instant::now();
            }
            self.prune_transfers();
            self.reap_exited_workers();
            let _ = self.quarantined.len();
        }
    }
}

impl SupervisorLoopState {
    /// Startup ordering is recovery classification -> stable logind snapshot
    /// (created before this state) -> registry reconciliation -> admission.
    /// A failure to classify any seat leaves it non-admitting.
    fn finish_discovery_reconciliation(&mut self) {
        let seats = self.admission.discovered_seats();
        for seat in seats {
            let recovery = self.recovery_admission_state(&seat);
            let _ = self.admission.finish_reconciliation(&seat, recovery);
        }
    }

    /// D-Bus hotplug signals are deliberately only wake-up hints.  A periodic
    /// full rescan also guarantees convergence when a signal is duplicated,
    /// reordered, or lost.
    fn reconcile_logind_seats(&mut self) {
        match crate::launcher::seat_discovery::stable_logind_seat_snapshot() {
            Ok(snapshot) => {
                let plan = self.admission.apply_logind_snapshot(snapshot);
                self.apply_logind_reconciliation_plan(plan);
                self.finish_discovery_reconciliation();
            }
            Err(crate::launcher::seat_discovery::SeatSnapshotError::OwnerChanged) => {
                self.admission.block_for_logind_owner_change();
            }
            Err(_) => {
                // No partial/failed enumeration may mutate the registry or
                // publish a seat. Existing lifecycle authority stays intact.
                self.admission.block_for_logind_owner_change();
            }
        }
    }

    fn apply_logind_reconciliation_plan(
        &mut self,
        plan: admission::SeatRegistryReconciliationPlan,
    ) {
        for action in plan.actions {
            match action {
                admission::SeatRegistryReconciliationAction::CancelPrecommit {
                    seat,
                    lifecycle_id,
                } => {
                    if let Some(index) = self.pending.iter().position(|entry| {
                        entry.record.seat == seat && entry.record.lifecycle_id == lifecycle_id
                    }) {
                        // This is the exact worker/transaction named by the
                        // reconciliation plan; no seat-wide fallback exists.
                        kill_shared_worker(&self.pending[index].child);
                    }
                }
                admission::SeatRegistryReconciliationAction::TransferToA3 {
                    seat,
                    lifecycle_id,
                } => {
                    if let Some(worker) = self.children.iter_mut().find(|worker| {
                        worker.record.seat == seat && worker.record.lifecycle_id == lifecycle_id
                    }) {
                        // A3 retains ownership for committed/running work. Its
                        // normal exact exit/recovery path now starts here.
                        let _ = request_worker_termination(worker);
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn recovery_admission_state(&mut self, seat: &str) -> RecoveryAdmissionState {
        let Some(ledger) = &self.ledger else {
            let state = RecoveryAdmissionState::Clear;
            self.admission.set_recovery_snapshot(&state);
            return state;
        };
        let Ok(ledger) = ledger.lock() else {
            let state = RecoveryAdmissionState::GloballyBlocked {
                reason: "recovery_ledger_unavailable",
            };
            self.admission.set_recovery_snapshot(&state);
            return state;
        };
        if ledger.startup_quarantined() || ledger.record_set_classification().global_quarantine {
            let state = RecoveryAdmissionState::GloballyBlocked {
                reason: "recovery_global_quarantine",
            };
            self.admission.set_recovery_snapshot(&state);
            return state;
        }
        if let Some(store) = &self.precommit_store {
            let Ok(store) = store.lock() else {
                let state = RecoveryAdmissionState::GloballyBlocked {
                    reason: "precommit_runtime_unavailable",
                };
                self.admission.set_recovery_snapshot(&state);
                return state;
            };
            if store.startup_quarantined() {
                let state = RecoveryAdmissionState::GloballyBlocked {
                    reason: "precommit_runtime_quarantine",
                };
                self.admission.set_recovery_snapshot(&state);
                return state;
            }
            if store.seat_startup_quarantined(seat) {
                let state = RecoveryAdmissionState::SeatBlocked {
                    seat: seat.to_owned(),
                    reason: "precommit_runtime_seat_blocked",
                };
                self.admission.set_recovery_snapshot(&state);
                return state;
            }
        }
        if ledger.seat_startup_quarantined(seat)
            || ledger.record_set_classification().seat_blocked(seat)
        {
            let state = RecoveryAdmissionState::SeatBlocked {
                seat: seat.to_owned(),
                reason: "recovery_seat_blocked",
            };
            self.admission.set_recovery_snapshot(&state);
            return state;
        }
        let state = RecoveryAdmissionState::Clear;
        self.admission.set_recovery_snapshot(&state);
        state
    }
}

/// Test-only entry point used by the root sacrificial-VT harness.  It invokes
/// the same administrative coordinator as the recovery socket, while the host
/// implementation is supplied by the test instead of Linux production I/O.
#[cfg(all(test, feature = "vt-integration-tests"))]
pub(crate) fn dispatch_recovery_admin_for_test(
    ledger: PersistentRecoveryLedger,
    host: RecoveryAdminHostRef,
    request: crate::RecoveryAdminRequest,
) -> (crate::RecoveryAdminResponse, bool, PersistentRecoveryLedger) {
    let requested_seat = match &request {
        crate::RecoveryAdminRequest::QueryProfile { ref binding } => binding.seat.clone(),
        crate::RecoveryAdminRequest::InspectVt { seat, .. }
        | crate::RecoveryAdminRequest::RetryVtDisallocate { seat, .. } => seat.clone(),
    };
    let ledger = Arc::new(Mutex::new(ledger));
    let mut state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(LinuxSupervisorRecoveryProvider),
        host,
        Some(ledger.clone()),
        None,
    );
    let response = state.recovery_admin(request).expect("fixture coordinator");
    let published_free = state.admission.is_free(&requested_seat);
    drop(state);
    let ledger = Arc::try_unwrap(ledger)
        .expect("fixture ledger sole owner")
        .into_inner()
        .expect("fixture ledger mutex");
    (response, published_free, ledger)
}

#[cfg(all(test, feature = "supervisor-test-fixtures"))]
mod admin_tests;

#[cfg(test)]
mod cancellation_fixtures;
#[cfg(test)]
mod v129_recovery_tests;
#[cfg(test)]
pub(in crate::launcher) use cancellation_fixtures::{
    p4_cancel_reserve_supervisor, p4_error_supervisor,
};

#[cfg(test)]
mod cancellation_reservation_tests;
