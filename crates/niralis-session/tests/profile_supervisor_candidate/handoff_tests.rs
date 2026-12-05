#[test]
fn handoff_rejects_divergent_attempt_and_duplicate_capture_authority() {
    use niralis_session::profile_supervisor_candidate::{prestart_fixture, ProfileReservationOutcome as Outcome};
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher};
    use std::{path::PathBuf, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let first = prestart_fixture(exe).unwrap();
    let replay = prestart_fixture(exe).unwrap();
    let divergent = prestart_fixture(exe).unwrap();
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"),
        session_probe_path: PathBuf::from("/bin/true"), timeout: Duration::from_secs(1),
        worker_environment: vec![], recovery_dir: root.path().join("recovery"),
        recovery_lock: root.path().join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    }).unwrap();
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "handoff-unique".into(), attempt: 72,
        generation: launcher.seat_generation("seat0").unwrap() };
    let mut first = first.bind(binding.clone()).unwrap();
    let mut replay = replay.bind(binding.clone()).unwrap();
    let mut other = binding; other.attempt += 1;
    let mut divergent = divergent.bind(other).unwrap();
    let outcome = launcher.reserve_authenticated_profile(first.request_authority().unwrap());
    assert_eq!(outcome, Outcome::Reserved);
    first.complete_authority(outcome).unwrap();
    assert_eq!(launcher.reserve_authenticated_profile(divergent.request_authority().unwrap()), Outcome::Unavailable);
    let outcome = launcher.reserve_authenticated_profile(replay.request_authority().unwrap());
    assert_eq!(outcome, Outcome::Reserved); // Idempotent reservation, not a second lease.
    replay.complete_authority(outcome).unwrap();
    let ticket = launcher.authorize_authenticated_profile_capture(first.request_capture_intent().unwrap()).unwrap();
    first.complete_capture_intent(true).unwrap();
    let _handoff = first.request_launch_handoff(ticket).unwrap();
    assert!(launcher.authorize_authenticated_profile_capture(replay.request_capture_intent().unwrap()).is_err());
    assert!(!launcher.fixture_reserve_traditional("seat0", "after-replay"));
}
