#[test]
fn lost_profile_reply_is_idempotent_and_restart_keeps_seat_quarantined() {
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher};
    use niralis_session::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
    use std::{path::PathBuf, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let first = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let second = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let changed = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let options = || PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"),
        timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.path().join("recovery"), recovery_lock: root.path().join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    };
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap();
    let generation = launcher.seat_generation("seat0").unwrap();
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "profile-lost".into(), attempt: 34, generation };
    let mut first = first.bind(binding.clone()).unwrap();
    assert!(launcher.fixture_drop_profile_reply(first.request_authority().unwrap()));
    drop(first);
    let mut second = second.bind(binding.clone()).unwrap();
    assert_eq!(launcher.reserve_authenticated_profile(second.request_authority().unwrap()), Outcome::Reserved);
    assert!(niralis_discovery::try_fence_profile_captures().is_err());
    let mut altered = binding.clone(); altered.attempt += 1;
    let mut changed = changed.bind(altered).unwrap();
    let changed_request = changed.request_authority().unwrap();
    assert_eq!(unsafe { libc::kill(second.pid() as i32, libc::SIGKILL) }, 0);
    assert!(second.complete_authority(Outcome::Reserved).is_err());
    assert_eq!(launcher.reserve_authenticated_profile(changed_request), Outcome::Unavailable);
    assert!(!launcher.fixture_reserve_traditional("seat0", "traditional-before-restart"));
    drop(changed); drop(second); drop(launcher);
    let query = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let divergent = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let absent = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let wrong_operation = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let restarted = WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap();
    assert!(niralis_discovery::try_fence_profile_captures().is_err());
    let mut query = query.bind(binding.clone()).unwrap();
    assert_eq!(restarted.query_authenticated_profile(query.query_authority().unwrap()), Outcome::Retained);
    query.complete_authority(Outcome::Retained).unwrap();
    let mut wrong = binding.clone(); wrong.attempt += 1;
    let mut divergent = divergent.bind(wrong).unwrap();
    assert_eq!(restarted.query_authenticated_profile(divergent.query_authority().unwrap()), Outcome::Unavailable);
    let mut wrong_operation = wrong_operation.bind(binding.clone()).unwrap();
    assert_eq!(restarted.reserve_authenticated_profile(wrong_operation.query_authority().unwrap()), Outcome::Unavailable);
    let mut unknown = binding; unknown.lifecycle = "absent-after-crash".into();
    let mut absent = absent.bind(unknown).unwrap();
    assert_eq!(restarted.query_authenticated_profile(absent.query_authority().unwrap()), Outcome::Indeterminate);
    assert!(!restarted.fixture_reserve_traditional("seat0", "traditional-after-restart"));
    assert!(root.path().join("admission/profile-lost.json").exists());
}

#[test]
fn persistent_query_across_actual_process_restart() {
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher};
    use niralis_session::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
    use std::{path::PathBuf, process::Command, time::Duration};
    const ENV_PHASE: &str = "NIRALIS_TEST_RESTART_PHASE";
    const ENV_ROOT: &str = "NIRALIS_TEST_RESTART_ROOT";
    if let Ok(phase) = std::env::var(ENV_PHASE) {
        let root = PathBuf::from(std::env::var_os(ENV_ROOT).unwrap());
        let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
        let child = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
        let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"),
            timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.join("recovery"), recovery_lock: root.join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        }).unwrap();
        let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "restart-process".into(), attempt: 123, generation: 1 };
        let mut child = child.bind(binding).unwrap();
        match phase.as_str() {
            "before" => { let _request = child.request_authority().unwrap(); std::process::exit(0); }
            "after" => { let request = child.request_authority().unwrap(); assert_eq!(launcher.reserve_authenticated_profile(request), Outcome::Reserved); std::process::exit(0); }
            "read-before" => assert_eq!(launcher.query_authenticated_profile(child.query_authority().unwrap()), Outcome::Indeterminate),
            "read-after" => { assert_eq!(launcher.query_authenticated_profile(child.query_authority().unwrap()), Outcome::Retained); assert!(!launcher.fixture_reserve_traditional("seat0", "traditional-after-process")); }
            _ => panic!("unknown phase"),
        }
        return;
    }
    for (write, read) in [("before", "read-before"), ("after", "read-after")] {
        let root = tempfile::tempdir().unwrap();
        for phase in [write, read] {
            let status = Command::new(std::env::current_exe().unwrap()).arg("--exact").arg("persistent_query_across_actual_process_restart")
                .env(ENV_PHASE, phase).env(ENV_ROOT, root.path()).status().unwrap();
            assert!(status.success(), "phase {phase} failed: {status}");
        }
    }
}
