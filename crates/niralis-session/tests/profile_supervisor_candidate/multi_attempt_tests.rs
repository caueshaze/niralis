// S1 process tests for NIR-I1C-SUPERVISOR alternative A: a clean terminal
// exchange returns the transport so the same supervisor child serves the next
// attempt under a fresh binding. Authority objects stay single-use.
use niralis_session::profile_supervisor_candidate::ProfileRollbackDisposalProof;
use niralis_session::AttemptCancelIdentity;

fn proof(attempt: u64) -> ProfileRollbackDisposalProof {
    ProfileRollbackDisposalProof::pre_capture_untainted(
        AttemptCancelIdentity::new(1, attempt).unwrap(),
    )
}

#[test]
fn second_attempt_after_clean_rollback_reuses_same_child() {
    let mut first = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(911))
        .unwrap();
    let pid = first.pid();
    first.request_authority().unwrap();
    first.complete_authority(Outcome::Reserved).unwrap();
    first.request_rollback(proof(911), None).unwrap();
    first.complete_rollback(true).unwrap();
    assert!(first.rollback_completed());
    let transport = first.into_transport().unwrap();
    assert_eq!(transport.pid(), pid);
    let mut second = transport.bind_attempt(binding(912)).unwrap();
    assert_eq!(second.pid(), pid);
    second.request_authority().unwrap();
    second.complete_authority(Outcome::Reserved).unwrap();
    second.request_rollback(proof(912), None).unwrap();
    second.complete_rollback(true).unwrap();
    let transport = second.into_transport().unwrap();
    let third = transport.bind_attempt(binding(913)).unwrap();
    assert_eq!(third.pid(), pid);
    third.disconnect();
}

#[test]
fn into_transport_rejected_without_terminal_completion() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(914))
        .unwrap();
    child.request_authority().unwrap();
    child.complete_authority(Outcome::Reserved).unwrap();
    assert!(child.into_transport().is_err());
}

#[test]
fn dead_context_cannot_recover_transport() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(915))
        .unwrap();
    child.request_authority().unwrap();
    child.complete_authority(Outcome::Reserved).unwrap();
    assert_eq!(unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) }, 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while child.require_alive().is_ok() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(child.is_dead());
    assert!(child.into_transport().is_err());
}

#[test]
fn rollback_then_handoff_same_child_via_arbiter() {
    use niralis_session::{
        PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher,
    };
    use std::{path::PathBuf, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: PathBuf::from("/bin/true"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: PathBuf::from("/bin/true"),
            timeout: Duration::from_secs(1),
            worker_environment: vec![],
            recovery_dir: root.path().join("recovery"),
            recovery_lock: root.path().join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .unwrap();
    let b1 = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "s1-rollback-first".into(),
        attempt: 921,
        generation: launcher.seat_generation("seat0").unwrap(),
    };
    let mut first = prestart_fixture(fixture_exe()).unwrap().bind(b1).unwrap();
    let pid = first.pid();
    let outcome = launcher.reserve_authenticated_profile(first.request_authority().unwrap());
    assert_eq!(outcome, Outcome::Reserved);
    first.complete_authority(outcome).unwrap();
    let rollback = first.request_rollback(proof(921), None).unwrap();
    launcher.rollback_authenticated_profile(rollback).unwrap();
    first.complete_rollback(true).unwrap();
    let b2 = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "s1-handoff-second".into(),
        attempt: 922,
        generation: launcher.seat_generation("seat0").unwrap(),
    };
    let mut second = first
        .into_transport()
        .unwrap()
        .bind_attempt(b2)
        .unwrap();
    assert_eq!(second.pid(), pid);
    let outcome = launcher.reserve_authenticated_profile(second.request_authority().unwrap());
    assert_eq!(outcome, Outcome::Reserved);
    second.complete_authority(outcome).unwrap();
    let ticket = launcher
        .authorize_authenticated_profile_capture(second.request_capture_intent().unwrap())
        .unwrap();
    second.complete_capture_intent(true).unwrap();
    let _handoff = second.request_launch_handoff(ticket).unwrap();
    assert!(second.handoff_completed());
    assert_eq!(second.pid(), pid);
}

fn fault_transport(arg: &str, attempt: u64) -> niralis_session::profile_supervisor_candidate::CandidateTransport {
    use niralis_session::profile_supervisor_candidate::prestart_fixture_with_arg;
    let mut first = prestart_fixture_with_arg(fixture_exe(), arg)
        .unwrap()
        .bind(binding(attempt))
        .unwrap();
    first.request_authority().unwrap();
    first.complete_authority(Outcome::Reserved).unwrap();
    first.request_rollback(proof(attempt), None).unwrap();
    first.complete_rollback(true).unwrap();
    first.into_transport().unwrap()
}

#[test]
fn second_attempt_rights_frame_rejected_without_leak() {
    // Isolated process (own fd table), like --rights-test above: global fd
    // counting in the parallel test process would race other tests.
    let status =
        std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
            .arg("--rights-second-test")
            .status()
            .unwrap();
    assert!(status.success());
}

#[test]
fn second_attempt_replayed_challenge_rejected() {
    let transport = fault_transport("--fault-replay-challenge-second", 933);
    assert!(transport.bind_attempt(binding(934)).is_err());
}

#[test]
fn second_attempt_replayed_terminal_frame_rejected() {
    let transport = fault_transport("--fault-terminal-replay-second", 935);
    assert!(transport.bind_attempt(binding(936)).is_err());
}

#[test]
fn child_death_between_attempts_prevents_rebind() {
    let mut first = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(937))
        .unwrap();
    first.request_authority().unwrap();
    first.complete_authority(Outcome::Reserved).unwrap();
    first.request_rollback(proof(937), None).unwrap();
    first.complete_rollback(true).unwrap();
    let transport = first.into_transport().unwrap();
    assert_eq!(unsafe { libc::kill(transport.pid() as i32, libc::SIGKILL) }, 0);
    assert!(transport.bind_attempt(binding(938)).is_err());
}

#[test]
fn handoff_then_rollback_same_child() {
    use niralis_session::{
        PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher,
    };
    use std::{path::PathBuf, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: PathBuf::from("/bin/true"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: PathBuf::from("/bin/true"),
            timeout: Duration::from_secs(1),
            worker_environment: vec![],
            recovery_dir: root.path().join("recovery"),
            recovery_lock: root.path().join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .unwrap();
    let b1 = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "s4-handoff-first".into(),
        attempt: 941,
        generation: launcher.seat_generation("seat0").unwrap(),
    };
    let mut first = prestart_fixture(fixture_exe()).unwrap().bind(b1).unwrap();
    let pid = first.pid();
    let outcome = launcher.reserve_authenticated_profile(first.request_authority().unwrap());
    assert_eq!(outcome, Outcome::Reserved);
    first.complete_authority(outcome).unwrap();
    let ticket = launcher
        .authorize_authenticated_profile_capture(first.request_capture_intent().unwrap())
        .unwrap();
    first.complete_capture_intent(true).unwrap();
    let _handoff = first.request_launch_handoff(ticket).unwrap();
    assert!(first.handoff_completed());
    // The handoff object above is consumed and dropped here; it cannot be
    // replayed into the next attempt. The child must serve a fresh binding.
    let mut second = first
        .into_transport()
        .unwrap()
        .bind_attempt(binding(942))
        .unwrap();
    assert_eq!(second.pid(), pid);
    second.request_authority().unwrap();
    second.complete_authority(Outcome::Reserved).unwrap();
    second.request_rollback(proof(942), None).unwrap();
    second.complete_rollback(true).unwrap();
    assert!(second.rollback_released());
}

#[test]
fn retained_rollback_cannot_recover_transport() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(943))
        .unwrap();
    child.request_authority().unwrap();
    child.complete_authority(Outcome::Reserved).unwrap();
    child.request_rollback(proof(943), None).unwrap();
    child.complete_rollback(false).unwrap();
    assert!(child.rollback_completed());
    assert!(!child.rollback_released());
    assert!(child.into_transport().is_err());
}
