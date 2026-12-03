use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct CountingHandler(AtomicUsize);

impl RecoveryAdminHandler for CountingHandler {
    fn handle_recovery_admin(
        &self,
        _request: RecoveryAdminRequest,
    ) -> std::result::Result<RecoveryAdminResponse, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(RecoveryAdminResponse::RetryAccepted {
            record_id: "record-a".to_owned(),
            sequence: 4,
            attempt_id: 3,
        })
    }
}

fn retry_request(version: u16) -> Vec<u8> {
    serde_json::to_vec(&RecoveryAdminEnvelope {
        version,
        message: RecoveryAdminRequest::RetryVtDisallocate {
            seat: "seat0".to_owned(),
            record_id: "record-a".to_owned(),
            record_sequence: 3,
            acknowledge_indeterminate: None,
        },
    })
    .unwrap()
}

#[test]
fn request_v1_is_rejected_before_handler_or_ledger_effects() {
    let handler = CountingHandler::default();

    let response = response_for_packet(&retry_request(1), &handler);

    assert!(matches!(
        response,
        RecoveryAdminResponse::Rejected { ref reason, .. }
            if reason == "unsupported recovery administration protocol version"
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn request_v2_reaches_handler_and_response_uses_protocol_v2() {
    let handler = CountingHandler::default();

    let message = response_for_packet(&retry_request(2), &handler);
    let encoded = serde_json::to_vec(&RecoveryAdminEnvelope {
        version: RECOVERY_ADMIN_PROTOCOL_VERSION,
        message,
    })
    .unwrap();
    let decoded: RecoveryAdminEnvelope<RecoveryAdminResponse> =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded.version, 2);
    assert!(matches!(
        decoded.message,
        RecoveryAdminResponse::RetryAccepted { attempt_id: 3, .. }
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

// Historical source guard, verified in recovery_admin.rs at base commit
// 0cf77259172550fef06229e982fe73f87425df42: exact equality with protocol v1
// precedes handler dispatch. This fixture is not an old daemon binary/socket.
fn historical_v1_dispatch_fixture<H: RecoveryAdminHandler>(
    bytes: &[u8],
    handler: &H,
) -> RecoveryAdminResponse {
    match serde_json::from_slice::<RecoveryAdminEnvelope<RecoveryAdminRequest>>(bytes) {
        Ok(envelope) if envelope.version == 1 => handler
            .handle_recovery_admin(envelope.message)
            .unwrap_or_else(|reason| RecoveryAdminResponse::Rejected {
                reason,
                sequence: None,
            }),
        Ok(_) => RecoveryAdminResponse::Rejected {
            reason: "unsupported recovery administration protocol version".to_owned(),
            sequence: None,
        },
        Err(_) => RecoveryAdminResponse::Rejected {
            reason: "invalid recovery administration request".to_owned(),
            sequence: None,
        },
    }
}

#[test]
fn historical_v1_dispatch_fixture_rejects_v2_before_handler_effects() {
    let handler = CountingHandler::default();

    let response = historical_v1_dispatch_fixture(&retry_request(2), &handler);

    assert!(matches!(
        response,
        RecoveryAdminResponse::Rejected { ref reason, .. }
            if reason == "unsupported recovery administration protocol version"
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn profile_query_requires_v3_and_legacy_requests_remain_v2() {
    use niralis_session::profile_supervisor_candidate::AttemptBinding;
    let handler = CountingHandler::default();
    let query = |version| serde_json::to_vec(&RecoveryAdminEnvelope {
        version, message: RecoveryAdminRequest::QueryProfile { binding: AttemptBinding { seat: "seat0".into(), lifecycle: "life".into(), attempt: 7, generation: 1 } },
    }).unwrap();
    assert!(matches!(response_for_packet(&query(2), &handler), RecoveryAdminResponse::Rejected { .. }));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    assert!(matches!(response_for_packet(&query(3), &handler), RecoveryAdminResponse::RetryAccepted { .. }));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    assert!(matches!(response_for_packet(&retry_request(3), &handler), RecoveryAdminResponse::Rejected { .. }));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn v3_dispatch_queries_persisted_profile_through_shared_arbiter() {
    use niralis_session::{PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode, WorkerSessionLauncher};
    use niralis_session::profile_supervisor_candidate::{AttemptBinding, ProfileReservationOutcome as Outcome};
    use std::{path::{Path, PathBuf}, time::Duration};
    struct Backend(WorkerSessionLauncher);
    impl RecoveryAdminHandler for Backend {
        fn handle_recovery_admin(&self, request: RecoveryAdminRequest) -> std::result::Result<RecoveryAdminResponse, String> {
            self.0.recovery_admin(request).map_err(|e| e.to_string())
        }
    }
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").unwrap();
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(Path::new(&exe)).unwrap();
    let options = || PersistentSupervisorFixtureOptions { worker_path: PathBuf::from("/bin/true"), session_child_path: PathBuf::from("/bin/true"), session_probe_path: PathBuf::from("/bin/true"), timeout: Duration::from_secs(1), worker_environment: vec![], recovery_dir: root.path().join("recovery"), recovery_lock: root.path().join("recovery.lock"), mode: SupervisorFixtureBoundaryMode::AlreadyEmpty };
    let launcher = WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap();
    let binding = AttemptBinding { seat: "seat0".into(), lifecycle: "admin-query".into(), attempt: 55, generation: launcher.seat_generation("seat0").unwrap() };
    let mut child = child.bind(binding.clone()).unwrap();
    assert_eq!(launcher.reserve_authenticated_profile(child.request_authority().unwrap()), Outcome::Reserved);
    drop(child); drop(launcher);
    let handler = Backend(WorkerSessionLauncher::new_profile_arbiter_fixture(options()).unwrap());
    let packet = |binding| serde_json::to_vec(&RecoveryAdminEnvelope { version: PROFILE_RECOVERY_PROTOCOL_VERSION, message: RecoveryAdminRequest::QueryProfile { binding } }).unwrap();
    assert!(matches!(response_for_packet(&packet(binding.clone()), &handler), RecoveryAdminResponse::ProfileRetention { outcome: Outcome::Retained }));
    let mut wrong = binding.clone(); wrong.attempt += 1;
    assert!(matches!(response_for_packet(&packet(wrong), &handler), RecoveryAdminResponse::ProfileRetention { outcome: Outcome::Unavailable }));
    let mut wrong_seat = binding.clone(); wrong_seat.seat = "seat1".into();
    assert!(matches!(response_for_packet(&packet(wrong_seat), &handler), RecoveryAdminResponse::ProfileRetention { outcome: Outcome::Unavailable }));
    assert!(!handler.0.fixture_reserve_traditional("seat0", "admin-query-competitor"));
    let no_ledger = Backend(WorkerSessionLauncher::new(PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), PathBuf::from("/bin/true"), Duration::from_secs(1), vec![]).unwrap());
    assert!(matches!(response_for_packet(&packet(binding), &no_ledger), RecoveryAdminResponse::ProfileRetention { outcome: Outcome::Indeterminate }));
}

#[test]
fn unprivileged_peer_cannot_reach_profile_dispatch() {
    if unsafe { libc::geteuid() } == 0 { return; }
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
    let (_client, server) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let handler = CountingHandler::default();
    assert_eq!(handle_connection(&server, &handler).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}
