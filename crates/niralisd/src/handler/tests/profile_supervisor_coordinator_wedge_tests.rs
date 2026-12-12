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

// Review B4: no attempt was ever bound, so a finish from a non-owner
// binding must preserve State::Prepared untouched (symmetric with Idle);
// the next legitimate bind proceeds normally. Prepared teardown stays on
// the real pre-bind closing paths (gate-closed bind test below, failed
// bind). This replaces the previous expectation that such a finish
// destroys the supervisor and latches Closed.
#[test]
fn foreign_finish_on_never_bound_preserves_prepared_then_legitimate_bind_works() {
    let (coordinator, pid) = coordinator();
    let b1 = binding(972);
    assert!(pid_alive(pid));
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(
        pid_alive(pid),
        "non-owner finish on Prepared must not touch the supervisor"
    );
    assert!(
        coordinator.bind_once(b1.clone()),
        "Prepared must remain bindable after a non-owner finish"
    );
    assert!(coordinator.request_authority(&b1).is_some());
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    wait_dead(pid);
    assert!(pid_gone(pid));
    assert!(
        !coordinator.bind_once(binding(973)),
        "Closed must reject rebind after the legitimate failed finish"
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

// Scenario distinction (review B3): the next two tests are NOT teardown
// timeouts. Externally-killed = child already dead before finish (first
// reap poll observes the exit). Stopped-child = SIGKILL reap observed
// inside the bound (SIGSTOP never delays SIGKILL). The effective timeout
// branch is exercised by teardown_timeout_latches_closed_and_reaps_later.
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

// Review B3: effective teardown timeout at the coordinator level. The
// injectable zero bound makes reap_bounded return false with the child
// still live (SIGKILL sent, exit not yet observed). Closed must latch
// anyway, rebind must stay rejected, and the deferred reaper must still
// collect the child afterwards (pid eventually gone, no zombie). Parent
// socket closure on this same timeout branch is proven at process level
// by transport_teardown_timeout_closes_socket_and_defers_reap.
#[test]
fn teardown_timeout_latches_closed_and_reaps_later() {
    let (mut coordinator, pid) = coordinator();
    coordinator.set_teardown_timeout_for_test(std::time::Duration::ZERO);
    let b1 = binding(982);
    assert!(coordinator.bind_once(b1.clone()));
    assert!(pid_alive(pid));
    let start = std::time::Instant::now();
    assert!(!coordinator.finish_attempt(&b1, FinishOutcome::Failed));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "timed-out teardown must return promptly, not wait unboundedly"
    );
    assert!(
        !coordinator.bind_once(binding(983)),
        "Closed must stay latched despite the teardown timeout"
    );
    assert!(!coordinator.still_alive());
    wait_dead(pid);
    assert!(
        pid_gone(pid),
        "deferred reaper must collect the child after the timeout"
    );
}
