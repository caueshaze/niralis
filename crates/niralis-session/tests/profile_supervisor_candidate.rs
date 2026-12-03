use niralis_session::profile_supervisor_candidate::{spawn_fixture, AttemptBinding};
use std::path::Path;
use std::os::fd::AsRawFd;

#[test]
fn real_child_authenticates_attempt_has_no_inherited_sentinel_and_is_reaped() {
    let sentinel = tempfile::tempfile().unwrap();
    let flags = unsafe { libc::fcntl(sentinel.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(unsafe { libc::fcntl(sentinel.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) }, 0);
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-1".into(), attempt: 42, generation: 5 };
    let mut child = spawn_fixture(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")), binding).unwrap();
    child.require_alive().unwrap();
    let pid = child.pid();
    child.disconnect();
    assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
}

#[test]
fn invalid_identity_never_starts_child() {
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-1".into(), attempt: 0, generation: 5 };
    assert!(spawn_fixture(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")), binding).is_err());
}

#[test]
fn killed_child_is_observed_without_claiming_seat_release() {
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-kill".into(), attempt: 43, generation: 5 };
    let mut child = spawn_fixture(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")), binding).unwrap();
    assert_eq!(unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) }, 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while child.require_alive().is_ok() && std::time::Instant::now() < deadline { std::thread::yield_now(); }
    assert!(child.require_alive().is_err());
}

#[test]
fn strict_candidate_refuses_shared_credentials_before_spawn() {
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-shared".into(), attempt: 44, generation: 5 };
    assert!(niralis_session::profile_supervisor_candidate::spawn_confined_candidate(
        Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")), binding,
        unsafe { libc::geteuid() }, unsafe { libc::getegid() },
    ).is_err());
}

#[test]
fn version_attempt_and_challenge_mismatch_are_rejected() {
    use niralis_session::profile_supervisor_candidate::fixture_validate_frame;
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-identity".into(), attempt: 45, generation: 5 };
    assert!(fixture_validate_frame(4, "ready", b.clone(), &b, [3;32], &[3;32]).is_ok());
    assert!(fixture_validate_frame(3, "ready", b.clone(), &b, [3;32], &[3;32]).is_err());
    assert!(fixture_validate_frame(4, "mutate", b.clone(), &b, [3;32], &[3;32]).is_err());
    let mut other = b.clone(); other.attempt += 1;
    assert!(fixture_validate_frame(4, "ready", other, &b, [3;32], &[3;32]).is_err());
    assert!(fixture_validate_frame(4, "ready", b.clone(), &b, [4;32], &[3;32]).is_err());
}

#[test]
fn kernel_credentials_reject_wrong_sender() {
    assert!(niralis_session::profile_supervisor_candidate::fixture_wrong_sender_is_rejected().is_ok());
}

#[test]
fn strict_status_rejects_mixed_ids_groups_capabilities_and_missing_fields() {
    use niralis_session::profile_supervisor_candidate::fixture_status_is_separated as verify;
    let s = "Uid:\t101 101 101 101\nGid:\t102 102 102 102\nGroups:\t\nCapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\nCapAmb:\t0000\nNoNewPrivs:\t1\n";
    assert!(verify(s, 101, 102));
    assert!(!verify(&s.replace("101 101 101 101", "101 101 0 101"), 101, 102));
    assert!(!verify(&s.replace("Groups:\t\n", "Groups:\t1\n"), 101, 102));
    assert!(!verify(&s.replace("CapEff:\t0000", "CapEff:\t0001"), 101, 102));
    assert!(!verify(&s.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"), 101, 102));
    assert!(!verify(&s.replace("CapAmb:\t0000\n", ""), 101, 102));
}

#[test]
fn disconnected_candidate_exits_without_mutating_authority() {
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-disconnect".into(), attempt: 46, generation: 5 };
    let child = spawn_fixture(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate")), binding).unwrap();
    child.disconnect_and_wait().unwrap();
}

#[test]
fn fixture_selector_only_spawns_for_profile() {
    use niralis_session::profile_supervisor_candidate::spawn_for_profile_fixture;
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "fixture-launch".into(), attempt: 47, generation: 5 };
    assert!(spawn_for_profile_fixture(Some(Path::new("/not/a/real/binary")), false, binding.clone()).unwrap().is_none());
    assert!(spawn_for_profile_fixture(None, true, binding.clone()).unwrap().is_none());
    let mut child = spawn_for_profile_fixture(Some(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))), true, binding).unwrap().unwrap();
    assert!(child.require_alive().is_ok());
}

#[test]
fn passed_capability_is_rejected_and_closed_in_isolated_process() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
        .arg("--rights-test").status().unwrap();
    assert!(status.success());
}

#[test]
fn prestarted_child_binds_attempt_after_descriptor_is_opened() {
    use niralis_session::profile_supervisor_candidate::prestart_fixture;
    let unbound = prestart_fixture(Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))).unwrap();
    // The fixture is already a distinct process before this stand-in FD exists.
    let fd = tempfile::tempfile().unwrap();
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) }, 0);
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "prestarted".into(), attempt: 48, generation: 5 };
    let mut child = unbound.bind(binding).unwrap();
    assert!(child.require_alive().is_ok());
}

#[test]
fn real_child_rejects_incompatible_preflight_version() {
    assert!(niralis_session::profile_supervisor_candidate::prestart_wrong_version_fixture(
        Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))).is_err());
}

#[test]
fn prestarted_child_death_refuses_binding() {
    let pending = niralis_session::profile_supervisor_candidate::prestart_fixture(
        Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))).unwrap();
    assert_eq!(unsafe { libc::kill(pending.pid().unwrap() as i32, libc::SIGKILL) }, 0);
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "dead-prestart".into(), attempt: 49, generation: 5 };
    assert!(pending.bind(b).is_err());
}

#[test]
fn startup_refuses_any_open_regular_fd_in_isolated_process() {
    assert!(std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
        .arg("--quiescence-test").status().unwrap().success());
}

#[test]
fn startup_refuses_concurrent_threads_in_isolated_process() {
    assert!(std::process::Command::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"))
        .arg("--thread-test").status().unwrap().success());
}

#[test]
fn child_reservation_is_exclusive_and_restart_quarantines_record() {
    use niralis_session::profile_supervisor_candidate::prestart_authority_fixture;
    let root = tempfile::tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("authority.lock");
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "exclusive-a".into(), attempt: 61, generation: 7 };
    let mut first = prestart_authority_fixture(exe, &records, &lock).unwrap().bind(b.clone()).unwrap();
    first.reserve_fixture(&b).unwrap();
    let record_path = records.join("exclusive-a.json");
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    assert_eq!(record["stage"], "reserved");
    assert_eq!(record["capability_attempt"], true);
    assert_eq!(record["admission_attempt_id"], 61);
    let b2 = AttemptBinding { seat: "seat0".into(), lifecycle: "exclusive-b".into(), attempt: 62, generation: 7 };
    if let Ok(mut second) = prestart_authority_fixture(exe, &records, &lock).unwrap().bind(b2.clone()) {
        assert!(second.reserve_fixture(&b2).is_err());
    }
    assert!(!records.join("exclusive-b.json").exists());
    first.disconnect();
    let mut recovered = prestart_authority_fixture(exe, &records, &lock).unwrap().bind(b2.clone()).unwrap();
    assert!(recovered.reserve_fixture(&b2).is_err());
    assert!(record_path.exists());
    assert!(!records.join("exclusive-b.json").exists());
}

#[test]
fn child_rejects_mutated_transaction_without_writing() {
    use niralis_session::profile_supervisor_candidate::prestart_authority_fixture;
    let root = tempfile::tempdir().unwrap();
    let records = root.path().join("records");
    let lock = root.path().join("authority.lock");
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "bound-a".into(), attempt: 71, generation: 8 };
    let mut child = prestart_authority_fixture(exe, &records, &lock).unwrap().bind(b.clone()).unwrap();
    let mut wrong = b.clone(); wrong.attempt += 1;
    assert!(child.reserve_fixture(&wrong).is_err());
    assert!(!records.join("bound-a.json").exists());
}

#[test]
fn lost_reservation_response_retains_record_and_restart_refuses() {
    use niralis_session::profile_supervisor_candidate::{prestart_authority_fixture, prestart_authority_lost_reply_fixture};
    let root = tempfile::tempdir().unwrap();
    let records = root.path().join("records"); let lock = root.path().join("authority.lock");
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let original = AttemptBinding { seat: "seat0".into(), lifecycle: "lost-reply".into(), attempt: 91, generation: 11 };
    let mut owner = prestart_authority_lost_reply_fixture(exe, &records, &lock).unwrap().bind(original.clone()).unwrap();
    assert!(owner.reserve_fixture(&original).is_err());
    assert!(records.join("lost-reply.json").exists());
    drop(owner);
    let next = AttemptBinding { seat: "seat0".into(), lifecycle: "after-loss".into(), attempt: 92, generation: 11 };
    let mut retry = prestart_authority_fixture(exe, &records, &lock).unwrap().bind(next.clone()).unwrap();
    assert!(retry.reserve_fixture(&next).is_err());
    assert!(records.join("lost-reply.json").exists());
    assert!(!records.join("after-loss.json").exists());
}

#[test]
fn legacy_cutover_is_shared_irreversible_and_fails_if_already_used() {
    use niralis_session::WorkerSessionLauncher;
    use std::path::PathBuf;
    use std::time::Duration;
    let make = || WorkerSessionLauncher::new(PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), Duration::from_secs(1), vec![]).unwrap();
    let old = make(); let clone = old.clone();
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
        let launcher = WorkerSessionLauncher::new(PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), Duration::from_secs(1), vec![]).unwrap();
        let a = launcher.clone(); let b = launcher.clone();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let x = barrier.clone(); let y = barrier.clone();
        let first = std::thread::spawn(move || { x.wait(); a.seal_legacy_profile_admission().is_ok() });
        let second = std::thread::spawn(move || { y.wait(); b.fixture_begin_legacy_profile_admission() });
        barrier.wait();
        assert_ne!(first.join().unwrap(), second.join().unwrap());
    }
}

#[test]
fn authenticated_child_requests_authority_only_once() {
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "request-one".into(), attempt: 24, generation: 1 };
    let mut child = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap().bind(b).unwrap();
    assert!(child.request_authority().is_ok());
    assert!(child.request_authority().is_err());
    assert!(child.complete_authority(niralis_session::profile_supervisor_candidate::ProfileReservationOutcome::Indeterminate).is_ok());
    assert!(child.complete_authority(niralis_session::profile_supervisor_candidate::ProfileReservationOutcome::Reserved).is_err());
}

#[test]
fn child_request_and_traditional_share_one_persistent_arbiter() {
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher};
    use niralis_session::profile_supervisor_candidate::ProfileReservationOutcome;
    use std::{path::PathBuf, sync::{Arc, Barrier}, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let exe = Path::new(env!("CARGO_BIN_EXE_fixture-profile-supervisor-candidate"));
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(exe).unwrap();
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"),
        timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.path().join("recovery"), recovery_lock: root.path().join("recovery.lock"),
        mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    }).unwrap();
    let generation = launcher.seat_generation("seat0").unwrap();
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "real-arbiter".into(), attempt: 33, generation };
    let mut child = child.bind(binding).unwrap();
    let request = child.request_authority().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let results = std::thread::scope(|scope| {
        let l = launcher.clone(); let b = barrier.clone();
        let profile = scope.spawn(move || { b.wait(); l.reserve_authenticated_profile(request) });
        let l = launcher.clone(); let b = barrier.clone();
        let traditional = scope.spawn(move || { b.wait(); l.fixture_reserve_traditional("seat0", "traditional-race") });
        (profile.join().unwrap(), traditional.join().unwrap())
    });
    assert_ne!(results.0 == ProfileReservationOutcome::Reserved, results.1);
    assert!(root.path().join("admission").read_dir().unwrap().next().is_some());
    drop(child);
    assert!(!launcher.fixture_reserve_traditional("seat0", "traditional-after-death"));
}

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
