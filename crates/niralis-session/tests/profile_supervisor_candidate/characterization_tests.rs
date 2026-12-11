// S0 characterization for NIR-I1C-SUPERVISOR alternative A: phase-order and
// liveness negatives that must hold before and after the persistent-supervisor
// change. Written against the one-shot baseline in 34e48df.
use niralis_session::profile_supervisor_candidate::{
    prestart_fixture, ProfileReservationOutcome as Outcome,
};

fn fixture_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
}

fn binding(attempt: u64) -> AttemptBinding {
    AttemptBinding {
        seat: "seat0".into(),
        lifecycle: format!("s0-characterization-{attempt}"),
        attempt,
        generation: 1,
    }
}

#[test]
fn non_reserved_completion_rejects_capture_phases() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(901))
        .unwrap();
    child.request_authority().unwrap();
    child
        .complete_authority(Outcome::Indeterminate)
        .unwrap();
    assert!(child.request_capture_intent().is_err());
    assert!(child.complete_capture_intent(true).is_err());
}

#[test]
fn capture_intent_and_completion_are_single_use() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(902))
        .unwrap();
    child.request_authority().unwrap();
    child.complete_authority(Outcome::Reserved).unwrap();
    child.request_capture_intent().unwrap();
    assert!(child.request_capture_intent().is_err());
    child.complete_capture_intent(true).unwrap();
    assert!(child.complete_capture_intent(true).is_err());
}

#[test]
fn killed_child_before_authority_rejects_exchange() {
    let mut child = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(903))
        .unwrap();
    assert_eq!(unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) }, 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while child.require_alive().is_ok() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(child.require_alive().is_err());
    assert!(child.request_authority().is_err());
}
