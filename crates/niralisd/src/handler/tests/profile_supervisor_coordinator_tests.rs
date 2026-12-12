//! NIR-I1C-SUPERVISOR S4 coordinator regressions (armed fixture child):
//! Idle/Busy/Closed transitions, binding validation on every consuming
//! method, stale/duplicate finish rejection, and fail-closed latching.
use std::path::PathBuf;

use niralis_session::profile_supervisor_candidate::{
    prestart_fixture, AttemptBinding, ProfileReservationOutcome as Outcome,
    ProfileRollbackDisposalProof,
};
use niralis_session::AttemptCancelIdentity;

use crate::profile_supervisor::{FinishOutcome, ProfileSupervisorCoordinator};

pub(super) fn binding(attempt: u64) -> AttemptBinding {
    AttemptBinding {
        seat: "seat0".into(),
        lifecycle: format!("coordinator-s4-{attempt}"),
        attempt,
        generation: 1,
    }
}

pub(super) fn proof(attempt: u64) -> ProfileRollbackDisposalProof {
    ProfileRollbackDisposalProof::pre_capture_untainted(
        AttemptCancelIdentity::new(1, attempt).unwrap(),
    )
}

pub(super) fn coordinator() -> (ProfileSupervisorCoordinator, u32) {
    let exe = PathBuf::from(std::env::var("NIRALIS_I1C_FIXTURE_BIN").expect("fixture binary path"));
    let unbound = prestart_fixture(&exe).unwrap();
    let pid = unbound.pid().unwrap();
    (
        ProfileSupervisorCoordinator::from_transfer_arbiter_fixture(unbound),
        pid,
    )
}

pub(super) fn rollback_clean(
    coordinator: &ProfileSupervisorCoordinator,
    b: &AttemptBinding,
    released: bool,
) {
    assert!(coordinator.request_authority(b).is_some());
    assert!(coordinator.complete_authority(b, Outcome::Reserved));
    let request = coordinator
        .request_rollback(b, proof(b.attempt), None)
        .unwrap();
    drop(request);
    assert!(coordinator.complete_rollback(b, released));
}

pub(super) fn wait_dead(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while unsafe { libc::kill(pid as i32, 0) } == 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
}

#[test]
fn busy_rejects_concurrent_bind_without_touching_active_context() {
    let (coordinator, _pid) = coordinator();
    let b1 = binding(951);
    assert!(coordinator.bind_once(b1.clone()));
    assert!(!coordinator.bind_once(binding(952)));
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(coordinator.complete_authority(&b1, Outcome::Reserved));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
}

#[test]
fn binding_mismatch_rejected_by_every_method_without_touching_context() {
    let (coordinator, _pid) = coordinator();
    let b1 = binding(953);
    let mut wrong = b1.clone();
    wrong.attempt += 1;
    wrong.lifecycle = "coordinator-s4-wrong".into();
    assert!(coordinator.bind_once(b1.clone()));
    assert!(coordinator.request_authority(&wrong).is_none());
    assert!(!coordinator.complete_authority(&wrong, Outcome::Reserved));
    assert!(coordinator.request_capture_intent(&wrong).is_none());
    assert!(!coordinator.complete_capture_intent(&wrong, true));
    assert!(coordinator
        .request_rollback(&wrong, proof(wrong.attempt), None)
        .is_none());
    assert!(!coordinator.complete_rollback(&wrong, true));
    assert!(!coordinator.finish_attempt(&wrong, FinishOutcome::Failed));
    // Legitimate context is untouched by every rejection above.
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(coordinator.complete_authority(&b1, Outcome::Reserved));
}

#[test]
fn clean_rollback_finish_returns_idle_and_next_attempt_binds() {
    let (coordinator, _pid) = coordinator();
    let b1 = binding(954);
    assert!(coordinator.bind_once(b1.clone()));
    rollback_clean(&coordinator, &b1, true);
    assert!(coordinator.finish_attempt(&b1, FinishOutcome::RolledBackReleased));
    // Duplicate finish against Idle changes nothing.
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::RolledBackReleased));
    let b2 = binding(955);
    assert!(coordinator.bind_once(b2.clone()));
    // Delayed finish for the previous attempt cannot disturb this one.
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(coordinator.request_authority(&b2).is_some());
    assert!(coordinator.complete_authority(&b2, Outcome::Reserved));
}

#[test]
fn rollback_retained_cannot_return_to_idle() {
    let (coordinator, _pid) = coordinator();
    let b1 = binding(956);
    assert!(coordinator.bind_once(b1.clone()));
    rollback_clean(&coordinator, &b1, false);
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::RolledBackReleased));
    assert!(!coordinator.bind_once(binding(957)));
}

#[test]
fn committed_finish_without_handoff_latches_closed() {
    let (coordinator, _pid) = coordinator();
    let b1 = binding(958);
    assert!(coordinator.bind_once(b1.clone()));
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(coordinator.complete_authority(&b1, Outcome::Reserved));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Committed));
    assert!(!coordinator.bind_once(binding(959)));
    assert!(coordinator.request_authority(&b1).is_none());
}

#[test]
fn child_death_between_attempts_prevents_rebind() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(960);
    assert!(coordinator.bind_once(b1.clone()));
    rollback_clean(&coordinator, &b1, true);
    assert!(coordinator.finish_attempt(&b1, FinishOutcome::RolledBackReleased));
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
    wait_dead(pid);
    assert!(!coordinator.still_alive());
    assert!(!coordinator.bind_once(binding(961)));
}

#[test]
fn child_death_during_active_attempt_latches_closed() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(962);
    assert!(coordinator.bind_once(b1.clone()));
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
    wait_dead(pid);
    assert!(coordinator.request_authority(&b1).is_none());
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(!coordinator.bind_once(binding(963)));
}

#[test]
fn child_death_after_terminal_exchange_before_finish_prevents_idle() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(964);
    assert!(coordinator.bind_once(b1.clone()));
    rollback_clean(&coordinator, &b1, true);
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
    wait_dead(pid);
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::RolledBackReleased));
    assert!(!coordinator.bind_once(binding(965)));
}
