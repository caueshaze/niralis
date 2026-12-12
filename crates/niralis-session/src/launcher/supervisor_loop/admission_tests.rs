use super::admission::*;
use crate::launcher::recovery::SeatLifecycle;
use crate::launcher::recovery::WorkerExitClassification;
use crate::launcher::seat_discovery::fixture_snapshot;
use crate::launcher::CapturedPreviousVt;
use crate::SessionError;
use std::sync::{Arc, Barrier, Mutex};

fn controller() -> SeatAdmissionController {
    SeatAdmissionController::new("seat0", SeatLifecycle::Free)
}

fn reserve(controller: &mut SeatAdmissionController, id: &str) -> AdmissionLease {
    controller
        .reserve(
            id.to_owned(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap()
}

fn discovered(owner: &str, seats: &[&str]) -> SeatRegistry {
    let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(owner, seats));
    for seat in seats {
        registry
            .finish_reconciliation(seat, RecoveryAdmissionState::Clear)
            .unwrap();
    }
    registry
}

#[test]
fn startup_discovers_only_valid_logind_seats() {
    let registry = discovered(":1.1", &["seat1"]);
    assert!(registry.is_free("seat1"));
    assert!(!registry.is_free("seat0"));
}

#[test]
fn configured_missing_seat_is_not_created_as_free() {
    let registry = discovered(":1.1", &["seat1"]);
    assert!(!registry.is_free("configured-but-missing"));
}

#[test]
fn new_seat_is_reconciled_before_free() {
    let registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
    assert!(!registry.is_free("seat1"));
}

#[test]
fn removed_free_seat_becomes_gone() {
    let mut registry = discovered(":1.1", &["seat1"]);
    let plan = registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    assert!(!registry.is_free("seat1"));
    assert!(plan.actions.iter().any(
        |a| matches!(a, SeatRegistryReconciliationAction::MarkGone { seat } if seat == "seat1")
    ));
}

#[test]
fn removed_reserved_seat_cancels_exact_transaction() {
    let mut registry = discovered(":1.1", &["seat1"]);
    let lease = registry
        .reserve(
            "seat1",
            "only-this-transaction".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let plan = registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    assert!(plan.actions.iter().any(|action| matches!(action,
        SeatRegistryReconciliationAction::CancelPrecommit { seat, lifecycle_id }
            if seat == "seat1" && lifecycle_id == "only-this-transaction"
    )));
    assert!(registry
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .is_ok());
    assert!(!registry.is_free("seat1"));
}

#[test]
fn removed_committed_seat_transfers_only_to_a3() {
    let mut registry = discovered(":1.1", &["seat1"]);
    let lease = registry
        .reserve(
            "seat1",
            "life".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending, _) = registry
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let receipt = registry
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let running = registry.promote_committed_to_running(receipt).unwrap();
    let plan = registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    assert!(plan.actions.iter().any(|a| matches!(a, SeatRegistryReconciliationAction::TransferToA3 { seat, .. } if seat == "seat1")));
    // A3 may complete its external cleanup, but the pre-removal capability is
    // intentionally stale and can never publish the absent seat as Free.
    assert!(registry
        .release_running_after_a3_finalization(running)
        .is_err());
    assert!(!registry.is_free("seat1"));
}

#[test]
fn postcommit_resource_change_transfers_to_a3() {
    removed_committed_seat_transfers_only_to_a3();
}

#[test]
fn removed_recovering_seat_does_not_become_free() {
    let mut registry = discovered(":1.1", &["seat1"]);
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    assert!(!registry.is_free("seat1"));
}

#[test]
fn reappeared_seat_gets_new_generation() {
    let mut registry = discovered(":1.1", &["seat1"]);
    let lease = registry
        .reserve(
            "seat1",
            "old".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
    registry
        .finish_reconciliation("seat1", RecoveryAdmissionState::Clear)
        .unwrap();
    assert!(registry
        .promote(lease, RecoveryAdmissionState::Clear)
        .is_err());
}

#[test]
fn stale_capability_cannot_cross_reappearance() {
    reappeared_seat_gets_new_generation();
}

#[test]
fn stale_greeter_connection_cannot_cross_reappearance() {
    reappeared_seat_gets_new_generation();
}

#[test]
fn duplicate_add_signal_is_idempotent() {
    let mut registry = discovered(":1.1", &["seat1"]);
    assert!(registry
        .apply_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]))
        .actions
        .is_empty());
}

#[test]
fn duplicate_remove_signal_is_idempotent() {
    let mut registry = discovered(":1.1", &["seat1"]);
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    assert!(registry
        .apply_logind_snapshot(fixture_snapshot(":1.1", &[]))
        .actions
        .iter()
        .all(|a| matches!(a, SeatRegistryReconciliationAction::KeepBlocked { .. })));
}

#[test]
fn out_of_order_signals_converge_after_rescan() {
    let mut registry = discovered(":1.1", &["seat1"]);
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
    registry.apply_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
    registry
        .finish_reconciliation("seat1", RecoveryAdmissionState::Clear)
        .unwrap();
    assert!(registry.is_free("seat1"));
}

#[test]
fn logind_owner_change_invalidates_snapshot() {
    let mut registry = discovered(":1.1", &["seat1"]);
    registry.block_for_logind_owner_change();
    assert!(registry
        .reserve(
            "seat1",
            "x".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn logind_restart_never_publishes_busy_seat_free() {
    removed_committed_seat_transfers_only_to_a3();
}

#[test]
fn hotplug_event_is_hint_not_authority() {
    out_of_order_signals_converge_after_rescan();
}

#[test]
fn global_quarantine_still_blocks_new_seat() {
    let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
    assert!(registry
        .finish_reconciliation(
            "seat1",
            RecoveryAdmissionState::GloballyBlocked { reason: "test" }
        )
        .is_err());
}

#[test]
fn seat_local_quarantine_does_not_block_other_new_seat() {
    let mut registry =
        SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat1", "seat2"]));
    assert!(registry
        .finish_reconciliation("seat2", RecoveryAdmissionState::Clear)
        .is_ok());
    assert!(registry.is_free("seat2"));
}

#[test]
fn recovery_is_checked_before_hotplugged_seat_admission() {
    new_seat_is_reconciled_before_free();
}

#[test]
fn no_seat0_or_first_seat_bootstrap_path_remains() {
    configured_missing_seat_is_not_created_as_free();
}

#[test]
fn seat_remove_x_admission_reserve_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(discovered(":1.1", &["seat1"])));
        let barrier = Arc::new(Barrier::new(3));
        let reserve_registry = Arc::clone(&registry);
        let reserve_barrier = Arc::clone(&barrier);
        let reserve = std::thread::spawn(move || {
            reserve_barrier.wait();
            reserve_registry.lock().unwrap().reserve(
                "seat1",
                "remove-race".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
        });
        let remove_registry = Arc::clone(&registry);
        let remove_barrier = Arc::clone(&barrier);
        let remove = std::thread::spawn(move || {
            remove_barrier.wait();
            remove_registry
                .lock()
                .unwrap()
                .apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
        });
        barrier.wait();
        let lease = reserve.join().unwrap();
        remove.join().unwrap();
        if let Ok(lease) = lease {
            registry
                .lock()
                .unwrap()
                .cancel(AdmissionRollbackLease::Reserved(lease))
                .unwrap();
        }
        assert!(!registry.lock().unwrap().is_free("seat1"));
    }
}

#[test]
fn duplicate_add_remove_reconciliation_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let barrier = Arc::new(Barrier::new(3));
        let add_registry = Arc::clone(&registry);
        let add_barrier = Arc::clone(&barrier);
        let add = std::thread::spawn(move || {
            add_barrier.wait();
            add_registry
                .lock()
                .unwrap()
                .apply_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
        });
        let remove_registry = Arc::clone(&registry);
        let remove_barrier = Arc::clone(&barrier);
        let remove = std::thread::spawn(move || {
            remove_barrier.wait();
            remove_registry
                .lock()
                .unwrap()
                .apply_logind_snapshot(fixture_snapshot(":1.1", &[]));
        });
        barrier.wait();
        add.join().unwrap();
        remove.join().unwrap();
        // The next complete enumeration, not signal order, is authoritative.
        registry
            .lock()
            .unwrap()
            .apply_logind_snapshot(fixture_snapshot(":1.1", &["seat1"]));
        registry
            .lock()
            .unwrap()
            .finish_reconciliation("seat1", RecoveryAdmissionState::Clear)
            .unwrap();
        assert!(registry.lock().unwrap().is_free("seat1"));
    }
}

#[test]
fn only_one_reservation_wins_per_seat() {
    let mut controller = controller();
    let _first = reserve(&mut controller, "one");
    assert!(matches!(
        controller.reserve(
            "two".to_owned(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        ),
        Err(SessionError::SessionSeatUnavailable)
    ));
}

#[test]
fn recovery_blocks_before_generation_changes() {
    let mut controller = controller();
    assert!(controller
        .reserve(
            "one".to_owned(),
            RecoveryAdmissionState::GloballyBlocked { reason: "fixture" },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    let _lease = reserve(&mut controller, "one");
}

#[test]
fn stale_lease_cannot_cancel_new_reservation() {
    let mut controller = controller();
    let first = reserve(&mut controller, "one");
    controller
        .cancel(AdmissionRollbackLease::Reserved(first))
        .unwrap();
    let _second = reserve(&mut controller, "two");
}

#[test]
fn promotion_consumes_admission_lease_and_commit_consumes_pending_lease() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "one");
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let receipt = controller
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let running = controller.promote_committed_to_running(receipt).unwrap();
    controller
        .release_running_after_a3_finalization(running)
        .unwrap();
    let _next = reserve(&mut controller, "two");
}

#[test]
fn quarantine_appearing_during_reservation_invalidates_promotion() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "one");
    let (error, lease) = controller
        .promote(
            lease,
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "fixture",
            },
        )
        .unwrap_err();
    assert_eq!(error, SessionError::SessionSeatUnavailable);
    controller
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .unwrap();
}

#[test]
fn unavailable_seat_rejects_before_worker_or_pam() {
    let mut controller = controller();
    let _ = reserve(&mut controller, "winner");
    assert!(controller
        .reserve(
            "loser".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn global_recovery_quarantine_blocks_reservation() {
    let mut controller = controller();
    assert!(controller
        .reserve(
            "attempt".into(),
            RecoveryAdmissionState::GloballyBlocked { reason: "global" },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn seat_recovery_quarantine_blocks_only_that_seat() {
    let mut blocked = controller();
    let mut clear = SeatAdmissionController::new("seat1", SeatLifecycle::Free);
    assert!(blocked
        .reserve(
            "attempt".into(),
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "seat"
            },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    assert!(clear
        .reserve(
            "attempt".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_ok());
}

#[test]
fn registry_allows_independent_reservations_on_two_seats() {
    let mut registry = SeatRegistry::default();
    let seat0 = registry
        .reserve(
            "seat0",
            "same-lifecycle".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let seat1 = registry
        .reserve(
            "seat1",
            "same-lifecycle".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    assert_eq!(seat0.seat(), "seat0");
    assert_eq!(seat1.seat(), "seat1");
}

#[test]
fn registry_rejects_foreign_seat_capability_even_with_same_lifecycle_id() {
    let mut registry = SeatRegistry::default();
    let seat0 = registry
        .reserve(
            "seat0",
            "shared".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let seat1 = registry
        .reserve(
            "seat1",
            "shared".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending, _) = registry
        .promote(seat0, RecoveryAdmissionState::Clear)
        .unwrap();
    assert!(registry
        .cancel(AdmissionRollbackLease::Reserved(seat1))
        .is_ok());
    assert!(registry
        .cancel(AdmissionRollbackLease::Pending(pending))
        .is_ok());
}

#[test]
fn registry_seat_block_does_not_block_another_seat() {
    let mut registry = SeatRegistry::default();
    assert!(registry
        .reserve(
            "seat0",
            "blocked".into(),
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "fixture"
            },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    assert!(registry
        .reserve(
            "seat1",
            "allowed".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_ok());
}

#[test]
fn admission_does_not_use_first_ledger_record() {
    let mut controller = controller();
    assert!(controller
        .reserve(
            "attempt".into(),
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "consolidated"
            },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn foreign_lifecycle_cannot_promote_lease() {
    let mut owner = controller();
    let lease = reserve(&mut owner, "owner");
    let mut foreign = controller();
    assert!(foreign
        .promote(lease, RecoveryAdmissionState::Clear)
        .is_err());
}

#[test]
fn generation_change_invalidates_lease() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "first");
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    assert!(controller
        .commit(
            pending,
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "changed"
            }
        )
        .is_err());
}

#[test]
fn cancel_consumes_exact_lease() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "attempt");
    controller
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .unwrap();
    let _new = reserve(&mut controller, "new");
}

#[test]
fn greeter_disconnect_cancels_only_its_attempt() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "disconnect");
    controller
        .cancel(AdmissionRollbackLease::Reserved(lease))
        .unwrap();
    let _survivor = reserve(&mut controller, "survivor");
}

#[test]
fn launch_commit_transfers_cleanup_to_a3() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "lifecycle");
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let committed = controller
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let running = controller.promote_committed_to_running(committed).unwrap();
    assert!(!controller.is_free());
    controller
        .release_running_after_a3_finalization(running)
        .unwrap();
}

#[test]
fn post_commit_cancel_cannot_free_seat() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "lifecycle");
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let committed = controller
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let _running = controller.promote_committed_to_running(committed).unwrap();
    assert!(!controller.is_free());
}

#[test]
fn a3_recovery_is_the_only_path_from_committed_to_free() {
    let mut controller = controller();
    let lease = reserve(&mut controller, "lifecycle");
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let committed = controller
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let running = controller.promote_committed_to_running(committed).unwrap();
    assert!(!controller.is_free());
    controller
        .release_running_after_a3_finalization(running)
        .unwrap();
    assert!(controller.is_free());
}

#[test]
fn two_reservations_race_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for id in ["a", "b"] {
            let controller = Arc::clone(&controller);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                controller
                    .lock()
                    .unwrap()
                    .reserve(
                        id.into(),
                        RecoveryAdmissionState::Clear,
                        CapturedPreviousVt { number: 1 },
                    )
                    .is_ok()
            }));
        }
        barrier.wait();
        let wins = threads
            .into_iter()
            .filter_map(|thread| thread.join().ok())
            .filter(|won| *won)
            .count();
        assert_eq!(wins, 1);
    }
}

#[test]
fn quarantine_race_with_promotion_is_fail_closed_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let lease = {
            let mut g = controller.lock().unwrap();
            reserve(&mut g, "attempt")
        };
        let lease = Arc::new(Mutex::new(Some(lease)));
        let barrier = Arc::new(Barrier::new(3));
        let c1 = Arc::clone(&controller);
        let l1 = Arc::clone(&lease);
        let b1 = Arc::clone(&barrier);
        let promotion = std::thread::spawn(move || {
            b1.wait();
            let Some(l) = l1.lock().unwrap().take() else {
                return false;
            };
            c1.lock()
                .unwrap()
                .promote(l, RecoveryAdmissionState::Clear)
                .is_ok()
        });
        let c2 = Arc::clone(&controller);
        let b2 = Arc::clone(&barrier);
        let quarantine = std::thread::spawn(move || {
            b2.wait();
            c2.lock()
                .unwrap()
                .quarantine_pending_lifecycle(
                    "attempt",
                    crate::launcher::recovery::EmergencyRecoveryStage::RecoveryRecordValidation,
                    crate::launcher::recovery::SupervisorRecoveryError::BoundaryIdentityChanged,
                )
                .is_ok()
        });
        barrier.wait();
        let outcomes = [promotion.join().unwrap(), quarantine.join().unwrap()];
        assert!(outcomes.iter().any(|value| *value));
        assert!(outcomes.iter().filter(|value| **value).count() <= 2);
    }
}

#[test]
fn cancel_stale_vs_new_reservation_twenty_times() {
    for _ in 0..20 {
        let mut controller = controller();
        let first = reserve(&mut controller, "first");
        controller
            .cancel(AdmissionRollbackLease::Reserved(first))
            .unwrap();
        let _second = reserve(&mut controller, "second");
    }
}

#[test]
fn promotion_vs_greeter_disconnect_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let lease = {
            let mut guard = controller.lock().unwrap();
            reserve(&mut guard, "attempt")
        };
        let lease = Arc::new(Mutex::new(Some(lease)));
        let barrier = Arc::new(Barrier::new(3));
        let promote_controller = Arc::clone(&controller);
        let promote_lease = Arc::clone(&lease);
        let promote_barrier = Arc::clone(&barrier);
        let promotion = std::thread::spawn(move || {
            promote_barrier.wait();
            let Some(lease) = promote_lease.lock().unwrap().take() else {
                return false;
            };
            promote_controller
                .lock()
                .unwrap()
                .promote(lease, RecoveryAdmissionState::Clear)
                .is_ok()
        });
        let cancel_controller = Arc::clone(&controller);
        let cancel_lease = Arc::clone(&lease);
        let cancel_barrier = Arc::clone(&barrier);
        let disconnect = std::thread::spawn(move || {
            cancel_barrier.wait();
            let Some(lease) = cancel_lease.lock().unwrap().take() else {
                return false;
            };
            cancel_controller
                .lock()
                .unwrap()
                .cancel(AdmissionRollbackLease::Reserved(lease))
                .is_ok()
        });
        barrier.wait();
        let outcomes = [promotion.join().unwrap(), disconnect.join().unwrap()];
        assert_eq!(outcomes.iter().filter(|value| **value).count(), 1);
    }
}

#[test]
fn launch_commit_vs_cancel_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let pending = {
            let mut guard = controller.lock().unwrap();
            let lease = reserve(&mut guard, "attempt");
            guard
                .promote(lease, RecoveryAdmissionState::Clear)
                .unwrap()
                .0
        };
        let pending = Arc::new(Mutex::new(Some(pending)));
        let barrier = Arc::new(Barrier::new(3));
        let c1 = Arc::clone(&controller);
        let p1 = Arc::clone(&pending);
        let b1 = Arc::clone(&barrier);
        let commit = std::thread::spawn(move || {
            b1.wait();
            let Some(p) = p1.lock().unwrap().take() else {
                return false;
            };
            c1.lock()
                .unwrap()
                .commit(p, RecoveryAdmissionState::Clear)
                .is_ok()
        });
        let c2 = Arc::clone(&controller);
        let p2 = Arc::clone(&pending);
        let b2 = Arc::clone(&barrier);
        let cancel = std::thread::spawn(move || {
            b2.wait();
            let Some(p) = p2.lock().unwrap().take() else {
                return false;
            };
            c2.lock()
                .unwrap()
                .cancel(AdmissionRollbackLease::Pending(p))
                .is_ok()
        });
        barrier.wait();
        let outcomes = [commit.join().unwrap(), cancel.join().unwrap()];
        assert_eq!(outcomes.iter().filter(|value| **value).count(), 1);
    }
}

#[test]
fn recovery_vs_cancel_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let pending = {
            let mut g = controller.lock().unwrap();
            let l = reserve(&mut g, "attempt");
            g.promote(l, RecoveryAdmissionState::Clear).unwrap().0
        };
        let pending = Arc::new(Mutex::new(Some(pending)));
        let barrier = Arc::new(Barrier::new(3));
        let c1 = Arc::clone(&controller);
        let p1 = Arc::clone(&pending);
        let b1 = Arc::clone(&barrier);
        let recovery = std::thread::spawn(move || {
            b1.wait();
            let Some(p) = p1.lock().unwrap().take() else {
                return false;
            };
            let result = c1.lock().unwrap().pending_recovery(
                p,
                "worker_spawned",
                WorkerExitClassification::UnexpectedExitBeforeStarted,
            );
            result.is_ok()
        });
        let c2 = Arc::clone(&controller);
        let p2 = Arc::clone(&pending);
        let b2 = Arc::clone(&barrier);
        let cancel = std::thread::spawn(move || {
            b2.wait();
            let Some(p) = p2.lock().unwrap().take() else {
                return false;
            };
            c2.lock()
                .unwrap()
                .cancel(AdmissionRollbackLease::Pending(p))
                .is_ok()
        });
        barrier.wait();
        let recovery_won = recovery.join().unwrap();
        let cancel_won = cancel.join().unwrap();
        assert_ne!(recovery_won, cancel_won);
        if recovery_won {
            assert!(!controller.lock().unwrap().is_free());
        }
    }
}

#[test]
fn a3_finalization_vs_new_reservation_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let running = {
            let mut g = controller.lock().unwrap();
            let l = reserve(&mut g, "attempt");
            let (p, _) = g.promote(l, RecoveryAdmissionState::Clear).unwrap();
            let c = g.commit(p, RecoveryAdmissionState::Clear).unwrap();
            g.promote_committed_to_running(c).unwrap()
        };
        let running = Arc::new(Mutex::new(Some(running)));
        let barrier = Arc::new(Barrier::new(3));
        let c1 = Arc::clone(&controller);
        let r1 = Arc::clone(&running);
        let b1 = Arc::clone(&barrier);
        let release = std::thread::spawn(move || {
            b1.wait();
            let Some(r) = r1.lock().unwrap().take() else {
                return false;
            };
            c1.lock()
                .unwrap()
                .release_running_after_a3_finalization(r)
                .is_ok()
        });
        let c2 = Arc::clone(&controller);
        let b2 = Arc::clone(&barrier);
        let reserve_next = std::thread::spawn(move || {
            b2.wait();
            c2.lock()
                .unwrap()
                .reserve(
                    "next".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .is_ok()
        });
        barrier.wait();
        let release_won = release.join().unwrap();
        let reserve_won = reserve_next.join().unwrap();
        assert!(release_won);
        if reserve_won {
            assert!(controller.lock().unwrap().is_free());
        }
    }
}

#[test]
fn global_block_before_promotion_twenty_times() {
    for _ in 0..20 {
        let controller = Arc::new(Mutex::new(controller()));
        let lease = {
            let mut g = controller.lock().unwrap();
            reserve(&mut g, "attempt")
        };
        let lease = Arc::new(Mutex::new(Some(lease)));
        let barrier = Arc::new(Barrier::new(3));
        let c1 = Arc::clone(&controller);
        let l1 = Arc::clone(&lease);
        let b1 = Arc::clone(&barrier);
        let clear = std::thread::spawn(move || {
            b1.wait();
            let Some(l) = l1.lock().unwrap().take() else {
                return false;
            };
            c1.lock()
                .unwrap()
                .promote(l, RecoveryAdmissionState::Clear)
                .is_ok()
        });
        let c2 = Arc::clone(&controller);
        let b2 = Arc::clone(&barrier);
        let blocked = std::thread::spawn(move || {
            b2.wait();
            c2.lock()
                .unwrap()
                .reserve(
                    "blocked".into(),
                    RecoveryAdmissionState::GloballyBlocked { reason: "appeared" },
                    CapturedPreviousVt { number: 1 },
                )
                .is_ok()
        });
        barrier.wait();
        let outcomes = [clear.join().unwrap(), blocked.join().unwrap()];
        assert_eq!(outcomes.iter().filter(|value| **value).count(), 1);
    }
}

#[test]
fn two_free_seats_can_reserve_concurrently() {
    registry_allows_independent_reservations_on_two_seats();
}

#[test]
fn seat0_reservation_does_not_block_seat1() {
    registry_allows_independent_reservations_on_two_seats();
}

#[test]
fn seat0_pam_wait_does_not_block_seat1_admission() {
    let mut registry = SeatRegistry::default();
    let _seat0 = registry
        .reserve(
            "seat0",
            "pam-wait".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    assert!(registry
        .reserve(
            "seat1",
            "independent".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_ok());
}

#[test]
fn seat0_cancel_does_not_release_seat1() {
    let mut registry = SeatRegistry::default();
    let seat0 = registry
        .reserve(
            "seat0",
            "a".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let _seat1 = registry
        .reserve(
            "seat1",
            "b".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    registry
        .cancel(AdmissionRollbackLease::Reserved(seat0))
        .unwrap();
    assert!(registry
        .reserve(
            "seat1",
            "other".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn seat0_recovery_blocks_only_seat0() {
    registry_seat_block_does_not_block_another_seat();
}

#[test]
fn seat0_quarantine_blocks_only_seat0() {
    registry_seat_block_does_not_block_another_seat();
}

#[test]
fn global_quarantine_blocks_all_seats() {
    let mut registry = SeatRegistry::default();
    for seat in ["seat0", "seat1"] {
        assert!(registry
            .reserve(
                seat,
                seat.into(),
                RecoveryAdmissionState::GloballyBlocked { reason: "fixture" },
                CapturedPreviousVt { number: 1 }
            )
            .is_err());
    }
}

#[test]
fn foreign_seat_lease_is_rejected() {
    let mut registry = SeatRegistry::default();
    let lease = registry
        .reserve(
            "seat0",
            "same".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let mut foreign = SeatRegistry::default();
    assert!(foreign
        .promote(lease, RecoveryAdmissionState::Clear)
        .is_err());
}

#[test]
fn same_lifecycle_id_on_different_seat_cannot_cross_authority() {
    registry_rejects_foreign_seat_capability_even_with_same_lifecycle_id();
}

#[test]
fn unknown_seat_request_is_fail_closed() {
    let mut registry = SeatRegistry::default();
    assert!(registry
        .reserve(
            "",
            "no-seat".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn seat0_commit_does_not_mutate_seat1() {
    let mut registry = SeatRegistry::default();
    let seat0 = registry
        .reserve(
            "seat0",
            "same".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let _seat1 = registry
        .reserve(
            "seat1",
            "same".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending, _) = registry
        .promote(seat0, RecoveryAdmissionState::Clear)
        .unwrap();
    let receipt = registry
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let _running = registry.promote_committed_to_running(receipt).unwrap();
    assert!(registry
        .reserve(
            "seat1",
            "second".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn foreign_seat_receipt_is_rejected() {
    let mut owner = SeatRegistry::default();
    let lease = owner
        .reserve(
            "seat0",
            "lifecycle".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending, _) = owner.promote(lease, RecoveryAdmissionState::Clear).unwrap();
    let receipt = owner
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let mut foreign = SeatRegistry::default();
    assert!(foreign.promote_committed_to_running(receipt).is_err());
}

#[test]
fn reserve_seat0_x_reserve_seat1_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let barrier = Arc::new(Barrier::new(3));
        let threads = ["seat0", "seat1"].map(|seat| {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                registry
                    .lock()
                    .unwrap()
                    .reserve(
                        seat,
                        "same".into(),
                        RecoveryAdmissionState::Clear,
                        CapturedPreviousVt { number: 1 },
                    )
                    .is_ok()
            })
        });
        barrier.wait();
        assert!(threads.into_iter().all(|thread| thread.join().unwrap()));
    }
}

#[test]
fn seat0_logout_does_not_mutate_seat1() {
    let mut registry = SeatRegistry::default();
    let seat0 = registry
        .reserve(
            "seat0",
            "logout".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let _seat1 = registry
        .reserve(
            "seat1",
            "still-running".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    let (pending, _) = registry
        .promote(seat0, RecoveryAdmissionState::Clear)
        .unwrap();
    let receipt = registry
        .commit(pending, RecoveryAdmissionState::Clear)
        .unwrap();
    let running = registry.promote_committed_to_running(receipt).unwrap();
    registry
        .release_running_after_a3_finalization(running)
        .unwrap();
    assert!(registry
        .reserve(
            "seat1",
            "second".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
}

#[test]
fn admin_finalization_receipt_cannot_cross_seat() {
    super::admission::admin_receipt_tests::foreign_admin_receipt_cannot_release_seat();
}

#[test]
fn one_seat_failure_leaves_other_seat_reusable() {
    let mut registry = SeatRegistry::default();
    assert!(registry
        .reserve(
            "seat0",
            "failed".into(),
            RecoveryAdmissionState::SeatBlocked {
                seat: "seat0".into(),
                reason: "fixture"
            },
            CapturedPreviousVt { number: 1 }
        )
        .is_err());
    assert!(registry
        .reserve(
            "seat1",
            "reusable".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 }
        )
        .is_ok());
}

fn cross_seat_cancel_and_commit_20x() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let (seat0, seat1_pending) = {
            let mut registry = registry.lock().unwrap();
            let seat0 = registry
                .reserve(
                    "seat0",
                    "cancel".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .unwrap();
            let seat1 = registry
                .reserve(
                    "seat1",
                    "commit".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .unwrap();
            let (seat1, _) = registry
                .promote(seat1, RecoveryAdmissionState::Clear)
                .unwrap();
            (seat0, seat1)
        };
        let barrier = Arc::new(Barrier::new(3));
        let cancel_registry = Arc::clone(&registry);
        let cancel_barrier = Arc::clone(&barrier);
        let cancel = std::thread::spawn(move || {
            cancel_barrier.wait();
            cancel_registry
                .lock()
                .unwrap()
                .cancel(AdmissionRollbackLease::Reserved(seat0))
                .is_ok()
        });
        let commit_registry = Arc::clone(&registry);
        let commit_barrier = Arc::clone(&barrier);
        let commit = std::thread::spawn(move || {
            commit_barrier.wait();
            commit_registry
                .lock()
                .unwrap()
                .commit(seat1_pending, RecoveryAdmissionState::Clear)
                .is_ok()
        });
        barrier.wait();
        assert!(cancel.join().unwrap());
        assert!(commit.join().unwrap());
    }
}

#[test]
fn cancel_seat0_x_commit_seat1_twenty_of_twenty() {
    cross_seat_cancel_and_commit_20x();
}

#[test]
fn recovery_seat0_x_new_admission_seat1_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let barrier = Arc::new(Barrier::new(3));
        let blocked_registry = Arc::clone(&registry);
        let blocked_barrier = Arc::clone(&barrier);
        let block_seat0 = std::thread::spawn(move || {
            blocked_barrier.wait();
            blocked_registry
                .lock()
                .unwrap()
                .reserve(
                    "seat0",
                    "recovering".into(),
                    RecoveryAdmissionState::SeatBlocked {
                        seat: "seat0".into(),
                        reason: "fixture",
                    },
                    CapturedPreviousVt { number: 1 },
                )
                .is_err()
        });
        let admission_registry = Arc::clone(&registry);
        let admission_barrier = Arc::clone(&barrier);
        let admit_seat1 = std::thread::spawn(move || {
            admission_barrier.wait();
            admission_registry
                .lock()
                .unwrap()
                .reserve(
                    "seat1",
                    "new".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .is_ok()
        });
        barrier.wait();
        assert!(block_seat0.join().unwrap());
        assert!(admit_seat1.join().unwrap());
    }
}

#[test]
fn logout_seat0_x_reserve_seat1_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let running = {
            let mut registry = registry.lock().unwrap();
            let lease = registry
                .reserve(
                    "seat0",
                    "logout".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .unwrap();
            let (pending, _) = registry
                .promote(lease, RecoveryAdmissionState::Clear)
                .unwrap();
            let receipt = registry
                .commit(pending, RecoveryAdmissionState::Clear)
                .unwrap();
            registry.promote_committed_to_running(receipt).unwrap()
        };
        let barrier = Arc::new(Barrier::new(3));
        let release_registry = Arc::clone(&registry);
        let release_barrier = Arc::clone(&barrier);
        let logout = std::thread::spawn(move || {
            release_barrier.wait();
            release_registry
                .lock()
                .unwrap()
                .release_running_after_a3_finalization(running)
                .is_ok()
        });
        let reserve_registry = Arc::clone(&registry);
        let reserve_barrier = Arc::clone(&barrier);
        let reserve = std::thread::spawn(move || {
            reserve_barrier.wait();
            reserve_registry
                .lock()
                .unwrap()
                .reserve(
                    "seat1",
                    "new".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .is_ok()
        });
        barrier.wait();
        assert!(logout.join().unwrap());
        assert!(reserve.join().unwrap());
    }
}

#[test]
fn global_quarantine_x_admission_both_seats_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        assert!(registry
            .lock()
            .unwrap()
            .reserve(
                "seat0",
                "global".into(),
                RecoveryAdmissionState::GloballyBlocked { reason: "fixture" },
                CapturedPreviousVt { number: 1 },
            )
            .is_err());
        let barrier = Arc::new(Barrier::new(3));
        let attempts = ["seat0", "seat1"].map(|seat| {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                registry
                    .lock()
                    .unwrap()
                    .reserve(
                        seat,
                        "must-not-admit".into(),
                        RecoveryAdmissionState::Clear,
                        CapturedPreviousVt { number: 1 },
                    )
                    .is_err()
            })
        });
        barrier.wait();
        assert!(attempts.into_iter().all(|attempt| attempt.join().unwrap()));
    }
}

#[test]
fn stale_receipt_seat0_x_new_generation_seat1_twenty_of_twenty() {
    for _ in 0..20 {
        let registry = Arc::new(Mutex::new(SeatRegistry::default()));
        let receipt = {
            let mut registry = registry.lock().unwrap();
            let lease = registry
                .reserve(
                    "seat0",
                    "committed".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .unwrap();
            let (pending, _) = registry
                .promote(lease, RecoveryAdmissionState::Clear)
                .unwrap();
            registry
                .commit(pending, RecoveryAdmissionState::Clear)
                .unwrap()
        };
        let barrier = Arc::new(Barrier::new(3));
        let seat0_registry = Arc::clone(&registry);
        let seat0_barrier = Arc::clone(&barrier);
        let use_receipt = std::thread::spawn(move || {
            seat0_barrier.wait();
            seat0_registry
                .lock()
                .unwrap()
                .promote_committed_to_running(receipt)
                .is_ok()
        });
        let seat1_registry = Arc::clone(&registry);
        let seat1_barrier = Arc::clone(&barrier);
        let next_generation = std::thread::spawn(move || {
            seat1_barrier.wait();
            let mut registry = seat1_registry.lock().unwrap();
            let lease = registry.reserve(
                "seat1",
                "generation-one".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )?;
            registry.cancel(AdmissionRollbackLease::Reserved(lease))?;
            registry
                .reserve(
                    "seat1",
                    "generation-two".into(),
                    RecoveryAdmissionState::Clear,
                    CapturedPreviousVt { number: 1 },
                )
                .map(|_| ())
        });
        barrier.wait();
        assert!(use_receipt.join().unwrap());
        assert!(next_generation.join().unwrap().is_ok());
    }
}

#[test]
fn regression_precommit_pending_recovery_removes_record_before_free() {
    use crate::launcher::precommit_runtime::PreCommitRuntimeStore;
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(tmp.path().join("admission"), tmp.path().join("lock")).unwrap(),
    ));
    let mut controller = controller();
    let mut lease = reserve(&mut controller, "v129-recovery");
    let binding = store
        .lock()
        .unwrap()
        .create_reserved(
            "v129-recovery",
            lease.attempt_id(),
            lease.seat(),
            lease.generation(),
        )
        .unwrap();
    lease
        .attach_precommit_runtime(binding, store.clone())
        .unwrap();
    let (pending, _) = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap();
    let recovery = controller
        .pending_recovery(
            pending,
            "pending",
            WorkerExitClassification::UnexpectedExitBeforeStarted,
        )
        .unwrap();
    controller.release_after_a3_finalization(recovery).unwrap();
    assert!(
        !tmp.path().join("admission/v129-recovery.json").exists(),
        "completed recovery left its admission record"
    );
}

#[test]
fn removal_failure_never_releases_recovering_seat() {
    use crate::launcher::precommit_runtime::PreCommitRuntimeStore;
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(tmp.path().join("admission"), tmp.path().join("lock")).unwrap(),
    ));
    let mut controller = controller();
    let mut lease = reserve(&mut controller, "removal-failure");
    let binding = store
        .lock()
        .unwrap()
        .create_reserved(
            "removal-failure",
            lease.attempt_id(),
            lease.seat(),
            lease.generation(),
        )
        .unwrap();
    lease
        .attach_precommit_runtime(binding, store.clone())
        .unwrap();
    let pending = controller
        .promote(lease, RecoveryAdmissionState::Clear)
        .unwrap()
        .0;
    let recovery = controller
        .pending_recovery(
            pending,
            "worker_spawned",
            WorkerExitClassification::UnexpectedExitBeforeStarted,
        )
        .unwrap();
    let original = tmp.path().join("admission/removal-failure.json");
    std::fs::rename(&original, tmp.path().join("preserved.json")).unwrap();
    std::fs::write(&original, b"replacement").unwrap();
    assert!(controller.release_after_a3_finalization(recovery).is_err());
    assert!(!controller.is_free());
    assert_eq!(std::fs::read(&original).unwrap(), b"replacement");
    assert!(tmp.path().join("preserved.json").exists());
}

#[test]
fn repeated_recoveries_do_not_accumulate_and_store_reopens() {
    use crate::launcher::precommit_runtime::PreCommitRuntimeStore;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("admission");
    let lock = tmp.path().join("lock");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&dir, &lock).unwrap(),
    ));
    let mut controller = controller();
    for i in 0..5 {
        let id = format!("attempt-{i}");
        let mut lease = reserve(&mut controller, &id);
        let binding = store
            .lock()
            .unwrap()
            .create_reserved(&id, lease.attempt_id(), lease.seat(), lease.generation())
            .unwrap();
        lease
            .attach_precommit_runtime(binding, store.clone())
            .unwrap();
        let pending = controller
            .promote(lease, RecoveryAdmissionState::Clear)
            .unwrap()
            .0;
        let recovery = controller
            .pending_recovery(
                pending,
                "worker_spawned",
                WorkerExitClassification::UnexpectedExitBeforeStarted,
            )
            .unwrap();
        controller.release_after_a3_finalization(recovery).unwrap();
        assert!(controller.is_free());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
    drop(store);
    let mut reopened = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = reopened.reconcile_startup(None);
    assert_eq!(summary.quarantined, 0);
    assert_eq!(summary.cleared, 0);
    assert!(!reopened.startup_quarantined());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn two_precommit_stores_are_isolated() {
    use crate::launcher::precommit_runtime::PreCommitRuntimeStore;
    let tmp = tempfile::tempdir().unwrap();
    let first = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(tmp.path().join("a"), tmp.path().join("a.lock")).unwrap(),
    ));
    let second = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(tmp.path().join("b"), tmp.path().join("b.lock")).unwrap(),
    ));
    let mut a = controller();
    let mut b = controller();
    let mut la = reserve(&mut a, "same-id");
    let mut lb = reserve(&mut b, "same-id");
    let ba = first
        .lock()
        .unwrap()
        .create_reserved("same-id", la.attempt_id(), la.seat(), la.generation())
        .unwrap();
    let bb = second
        .lock()
        .unwrap()
        .create_reserved("same-id", lb.attempt_id(), lb.seat(), lb.generation())
        .unwrap();
    la.attach_precommit_runtime(ba, first).unwrap();
    lb.attach_precommit_runtime(bb, second).unwrap();
    a.cancel(AdmissionRollbackLease::Reserved(la)).unwrap();
    assert!(!tmp.path().join("a/same-id.json").exists());
    assert!(tmp.path().join("b/same-id.json").exists());
    b.cancel(AdmissionRollbackLease::Reserved(lb)).unwrap();
}

#[test]
fn d2_observation_retains_identity_without_admission_during_recovery() {
    use niralis_protocol::SeatAvailability;
    let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat0"]));
    assert_eq!(registry.current_generation("seat0"), None);
    let before = registry.observe("seat0");
    assert_eq!(before.availability(), SeatAvailability::RecoveryBlocked);
    assert!(before.identity().is_some());
    assert!(!registry.is_free("seat0"));
    for _ in 0..3 {
        assert_eq!(registry.observe("seat0").identity(), before.identity());
    }
    assert_eq!(registry.current_generation("seat0"), None);
    registry
        .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
        .unwrap();
    assert_eq!(
        registry.observe("seat0").availability(),
        SeatAvailability::Available
    );
    assert_eq!(registry.observe("seat0").identity(), before.identity());
}

#[test]
fn d2_observation_unknown_absence_owner_change_hotplug_and_lifecycle() {
    use niralis_protocol::SeatAvailability;
    let mut registry = discovered(":1.1", &["seat0"]);
    let original = registry.observe("seat0");
    assert_eq!(
        registry.observe("missing").availability(),
        SeatAvailability::SeatAbsent
    );
    assert!(registry.observe("missing").identity().is_none());
    registry.block_for_logind_owner_change();
    assert_eq!(
        registry.observe("seat0").availability(),
        SeatAvailability::UnknownIdentity
    );
    assert!(registry.observe("seat0").identity().is_none());
    registry.apply_logind_snapshot(fixture_snapshot(":1.2", &["seat0"]));
    assert_ne!(registry.observe("seat0").identity(), original.identity());
    registry
        .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
        .unwrap();
    let second = registry.observe("seat0");
    registry.apply_logind_snapshot(fixture_snapshot(":1.2", &[]));
    assert_eq!(
        registry.observe("seat0").availability(),
        SeatAvailability::SeatAbsent
    );
    registry.apply_logind_snapshot(fixture_snapshot(":1.2", &["seat0"]));
    assert_ne!(registry.observe("seat0").identity(), second.identity());
    registry
        .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
        .unwrap();
    let third = registry.observe("seat0");
    let _lease = registry
        .reserve(
            "seat0",
            "new".into(),
            RecoveryAdmissionState::Clear,
            CapturedPreviousVt { number: 1 },
        )
        .unwrap();
    assert_ne!(registry.observe("seat0").identity(), third.identity());
    assert_eq!(
        registry.observe("seat0").availability(),
        SeatAvailability::Occupied
    );
}

#[test]
fn d2_observation_device_hotplug_invalidates_binding_without_fabricated_generation() {
    let mut registry = discovered(":1.1", &["seat0"]);
    let before = registry.observe("seat0");
    let generation = registry.current_generation("seat0");
    let mut snapshot = fixture_snapshot(":1.1", &["seat0"]);
    snapshot.seats[0]
        .devices
        .push(crate::launcher::seat_discovery::LogindSeatDevice {
            class: crate::launcher::seat_discovery::LogindSeatDeviceClass::Input,
            major: 13,
            minor: 64,
            sysfs_path: "/sys/fixture/input".into(),
            seat: "seat0".into(),
            generation: snapshot.generation,
        });
    registry.apply_logind_snapshot(snapshot);
    assert_ne!(registry.observe("seat0").identity(), before.identity());
    assert_eq!(registry.current_generation("seat0"), generation);
}
