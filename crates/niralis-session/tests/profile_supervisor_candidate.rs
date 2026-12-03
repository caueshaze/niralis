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
    assert!(fixture_validate_frame(1, "ready", b.clone(), &b, [3;32], &[3;32]).is_ok());
    assert!(fixture_validate_frame(2, "ready", b.clone(), &b, [3;32], &[3;32]).is_err());
    assert!(fixture_validate_frame(1, "mutate", b.clone(), &b, [3;32], &[3;32]).is_err());
    let mut other = b.clone(); other.attempt += 1;
    assert!(fixture_validate_frame(1, "ready", other, &b, [3;32], &[3;32]).is_err());
    assert!(fixture_validate_frame(1, "ready", b.clone(), &b, [4;32], &[3;32]).is_err());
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
