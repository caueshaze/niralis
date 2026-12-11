use super::*;

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn v3_dispatch_queries_persisted_profile_through_shared_arbiter() {
    use niralis_session::profile_supervisor_candidate::{
        AttemptBinding, ProfileReservationOutcome as Outcome,
    };
    use niralis_session::{
        PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher,
    };
    use std::{
        path::{Path, PathBuf},
        time::Duration,
    };
    struct Backend(WorkerSessionLauncher);
    impl RecoveryAdminHandler for Backend {
        fn handle_recovery_admin(
            &self,
            request: RecoveryAdminRequest,
        ) -> std::result::Result<RecoveryAdminResponse, String> {
            self.0.recovery_admin(request).map_err(|e| e.to_string())
        }
    }
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").unwrap();
    let child =
        niralis_session::profile_supervisor_candidate::prestart_fixture(Path::new(&exe)).unwrap();
    let options = || PersistentSupervisorFixtureOptions {
        worker_path: PathBuf::from("/bin/true"),
        session_child_path: PathBuf::from("/bin/true"),
        session_probe_path: PathBuf::from("/bin/true"),
        timeout: Duration::from_secs(1),
        worker_environment: vec![],
        recovery_dir: root.path().join("recovery"),
        recovery_lock: root.path().join("recovery.lock"),
        mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
    };
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap();
    let binding = AttemptBinding {
        seat: "seat0".into(),
        lifecycle: "admin-query".into(),
        attempt: 55,
        generation: launcher.seat_generation("seat0").unwrap(),
    };
    let mut child = child.bind(binding.clone()).unwrap();
    assert_eq!(
        launcher.reserve_authenticated_profile(child.request_authority().unwrap()),
        Outcome::Reserved
    );
    drop(child);
    drop(launcher);
    let handler = Backend(WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap());
    let packet = |binding| {
        serde_json::to_vec(&RecoveryAdminEnvelope {
            version: PROFILE_RECOVERY_PROTOCOL_VERSION,
            message: RecoveryAdminRequest::QueryProfile { binding },
        })
        .unwrap()
    };
    assert!(matches!(
        response_for_packet(&packet(binding.clone()), &handler),
        RecoveryAdminResponse::ProfileRetention {
            outcome: Outcome::Retained
        }
    ));
    let mut wrong = binding.clone();
    wrong.attempt += 1;
    assert!(matches!(
        response_for_packet(&packet(wrong), &handler),
        RecoveryAdminResponse::ProfileRetention {
            outcome: Outcome::Unavailable
        }
    ));
    let mut wrong_seat = binding.clone();
    wrong_seat.seat = "seat1".into();
    assert!(matches!(
        response_for_packet(&packet(wrong_seat), &handler),
        RecoveryAdminResponse::ProfileRetention {
            outcome: Outcome::Unavailable
        }
    ));
    assert!(!handler
        .0
        .fixture_reserve_traditional("seat0", "admin-query-competitor"));
    let no_ledger = Backend(
        WorkerSessionLauncher::new(
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            PathBuf::from("/bin/true"),
            Duration::from_secs(1),
            vec![],
        )
        .unwrap(),
    );
    assert!(matches!(
        response_for_packet(&packet(binding), &no_ledger),
        RecoveryAdminResponse::ProfileRetention {
            outcome: Outcome::Indeterminate
        }
    ));
}

#[test]
fn unprivileged_peer_cannot_reach_profile_dispatch() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let mut fds = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        },
        0
    );
    let (_client, server) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let handler = CountingHandler::default();
    assert_eq!(
        handle_connection(&server, &handler).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}
