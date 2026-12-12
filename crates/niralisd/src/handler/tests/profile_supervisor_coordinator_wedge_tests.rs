//! NIR-I1C-SUPERVISOR-WEDGE (D1) coordinator regressions: entering Closed
//! tears the owned supervisor child down explicitly (bounded reap) on
//! every closing path. Sibling helpers live in
//! `profile_supervisor_coordinator_tests`.
use std::path::PathBuf;

use niralis_session::profile_supervisor_candidate::{
    prestart_fixture, ProfileReservationOutcome as Outcome,
};

use super::profile_supervisor_coordinator_tests::{binding, coordinator, wait_dead};
use crate::profile_supervisor::{FinishOutcome, ProfileSupervisorCoordinator};

// NIR-I1C-SUPERVISOR-WEDGE (D1) regressions: entering Closed tears the owned
// supervisor child down explicitly (bounded reap) on every closing path,
// including before the first authority exchange; a verdict for a foreign
// binding never touches the legitimate context.
fn pid_alive(pid: u32) -> bool {
    (unsafe { libc::kill(pid as i32, 0) }) == 0
}

fn pid_gone(pid: u32) -> bool {
    !pid_alive(pid)
}

#[test]
fn failed_finish_before_authority_exchange_reaps_child_and_latches_closed() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(970);
    assert!(coordinator.bind_once(b1.clone()));
    assert!(pid_alive(pid));
    let start = std::time::Instant::now();
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "teardown must be bounded"
    );
    wait_dead(pid);
    assert!(pid_gone(pid), "child must be reaped, not orphaned");
    assert!(
        !coordinator.bind_once(binding(971)),
        "Closed must reject rebind"
    );
}

#[test]
fn finish_on_never_bound_child_tears_it_down_and_latches_closed() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(972);
    assert!(pid_alive(pid));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    wait_dead(pid);
    assert!(pid_gone(pid), "never-bound child must not survive Closed");
    assert!(
        !coordinator.bind_once(binding(973)),
        "Closed must reject rebind"
    );
}

#[test]
fn gate_closed_bind_tears_down_never_bound_child() {
    let exe = PathBuf::from(std::env::var("NIRALIS_I1C_FIXTURE_BIN").expect("fixture binary path"));
    let unbound = prestart_fixture(&exe).unwrap();
    let pid = unbound.pid().unwrap();
    let coordinator = ProfileSupervisorCoordinator::from_fixture_closed(unbound);
    assert!(!coordinator.bind_once(binding(974)));
    wait_dead(pid);
    assert!(pid_gone(pid), "refused bind must not retain the child");
    assert!(!coordinator.bind_once(binding(974)));
}

#[test]
fn foreign_finish_preserves_legitimate_context_then_own_finish_reaps() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(975);
    let mut wrong = b1.clone();
    wrong.attempt += 1;
    wrong.lifecycle = "wedge-wrong".into();
    assert!(coordinator.bind_once(b1.clone()));
    assert!(!coordinator.finish_attempt(&wrong, FinishOutcome::Failed));
    assert!(pid_alive(pid), "foreign finish must not touch the child");
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(coordinator.complete_authority(&b1, Outcome::Reserved));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    wait_dead(pid);
    assert!(pid_gone(pid));
}

#[test]
fn failed_finish_after_authority_reaps_child_and_latches_closed() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(976);
    assert!(coordinator.bind_once(b1.clone()));
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(coordinator.complete_authority(&b1, Outcome::Reserved));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    wait_dead(pid);
    assert!(pid_gone(pid));
    assert!(!coordinator.bind_once(binding(977)));
}

#[test]
fn finish_with_externally_killed_child_stays_closed() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(978);
    assert!(coordinator.bind_once(b1.clone()));
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    wait_dead(pid);
    assert!(pid_gone(pid));
    assert!(!coordinator.still_alive());
    assert!(!coordinator.bind_once(binding(979)));
}

#[test]
fn teardown_reaps_stopped_child_within_bound() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(980);
    assert!(coordinator.bind_once(b1.clone()));
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
    let start = std::time::Instant::now();
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "teardown of a stopped child must stay bounded"
    );
    wait_dead(pid);
    assert!(pid_gone(pid), "stopped child must be reaped by teardown");
    assert!(!coordinator.bind_once(binding(981)));
}
