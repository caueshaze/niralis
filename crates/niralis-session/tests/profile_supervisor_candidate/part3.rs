#[test]
fn prestarted_child_binds_attempt_after_descriptor_is_opened() {
    use niralis_session::profile_supervisor_candidate::prestart_fixture;
    let unbound = prestart_fixture(Path::new(env!(
        "CARGO_BIN_EXE_fixture-profile-supervisor-candidate"
    )))
    .unwrap();
    // The fixture is already a distinct process before this stand-in FD exists.
    let fd = tempfile::tempfile().unwrap();
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
        0
    );
    let binding = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "prestarted".into(),
        attempt: 48,
        generation: 5,
    };
    let mut child = unbound.bind(binding).unwrap();
    assert!(child.require_alive().is_ok());
}

#[test]
fn real_child_rejects_incompatible_preflight_version() {
    assert!(
        niralis_session::profile_supervisor_candidate::prestart_wrong_version_fixture(Path::new(
            env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")
        ))
        .is_err()
    );
}

#[test]
fn prestarted_child_death_refuses_binding() {
    let pending = niralis_session::profile_supervisor_candidate::prestart_fixture(Path::new(env!(
        "CARGO_BIN_EXE_fixture-profile-supervisor-candidate"
    )))
    .unwrap();
    assert_eq!(
        unsafe { libc::kill(pending.pid().unwrap() as i32, libc::SIGKILL) },
        0
    );
    let b = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "dead-prestart".into(),
        attempt: 49,
        generation: 5,
    };
    assert!(pending.bind(b).is_err());
}

#[test]
fn startup_refuses_any_open_regular_fd_in_isolated_process() {
    assert!(
        std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
            .arg("--quiescence-test")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn startup_refuses_concurrent_threads_in_isolated_process() {
    assert!(
        std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
            .arg("--thread-test")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn legacy_cutover_is_shared_irreversible_and_fails_if_already_used() {
    use niralis_session::WorkerSessionLauncher;
    use std::path::PathBuf;
    use std::time::Duration;
    let make = || {
        WorkerSessionLauncher::new(
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            Duration::from_secs(1),
            vec![],
        )
        .unwrap()
    };
    let old = make();
    let clone = old.clone();
    old.seal_legacy_profile_admission().unwrap();
    assert!(!clone.fixture_begin_legacy_profile_admission());
    assert!(clone.seal_legacy_profile_admission().is_ok());
    let used = make();
    assert!(used.fixture_begin_legacy_profile_admission());
    assert!(used.seal_legacy_profile_admission().is_err());
}

#[test]
fn concurrent_legacy_start_and_cutover_cannot_both_win() {
    use niralis_session::WorkerSessionLauncher;
    use std::path::PathBuf;
    use std::time::Duration;
    for _ in 0..16 {
        let launcher = WorkerSessionLauncher::new(
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            Duration::from_secs(1),
            vec![],
        )
        .unwrap();
        let a = launcher.clone();
        let b = launcher.clone();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let x = barrier.clone();
        let y = barrier.clone();
        let first = std::thread::spawn(move || {
            x.wait();
            a.seal_legacy_profile_admission().is_ok()
        });
        let second = std::thread::spawn(move || {
            y.wait();
            b.fixture_begin_legacy_profile_admission()
        });
        barrier.wait();
        assert_ne!(first.join().unwrap(), second.join().unwrap());
    }
}

#[test]
fn authenticated_child_requests_authority_only_once() {
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let b = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "request-one".into(),
        attempt: 24,
        generation: 1,
    };
    let mut child = niralis_session::profile_supervisor_candidate::prestart_fixture(exe)
        .unwrap()
        .bind(b)
        .unwrap();
    assert!(child.request_authority().is_ok());
    assert!(child.request_authority().is_err());
    assert!(child
        .complete_authority(
            niralis_session::profile_supervisor_candidate::ProfileReservationOutcome::Indeterminate
        )
        .is_ok());
    assert!(child
        .complete_authority(
            niralis_session::profile_supervisor_candidate::ProfileReservationOutcome::Reserved
        )
        .is_err());
}

#[test]
fn child_request_and_traditional_share_one_persistent_arbiter() {
    use niralis_session::profile_supervisor_candidate::ProfileReservationOutcome;
    use niralis_session::{
        PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher,
    };
    use std::{
        path::PathBuf,
        sync::{Arc, Barrier},
        time::Duration,
    };
    let root = tempfile::tempdir().unwrap();
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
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
    let generation = launcher.seat_generation("seat0").unwrap();
    let binding = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "real-arbiter".into(),
        attempt: 33,
        generation,
    };
    let mut child = child.bind(binding).unwrap();
    let request = child.request_authority().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let results = std::thread::scope(|scope| {
        let l = launcher.clone();
        let b = barrier.clone();
        let profile = scope.spawn(move || {
            b.wait();
            l.reserve_authenticated_profile(request)
        });
        let l = launcher.clone();
        let b = barrier.clone();
        let traditional = scope.spawn(move || {
            b.wait();
            l.fixture_reserve_traditional("seat0", "traditional-race")
        });
        (profile.join().unwrap(), traditional.join().unwrap())
    });
    assert_ne!(results.0 == ProfileReservationOutcome::Reserved, results.1);
    assert!(root
        .path()
        .join("admission")
        .read_dir()
        .unwrap()
        .next()
        .is_some());
    drop(child);
    assert!(!launcher.fixture_reserve_traditional("seat0", "traditional-after-death"));
}
