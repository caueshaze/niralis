#[test]
fn relative_worker_path_is_rejected() {
    let error = WorkerSessionLauncher::new(
        PathBuf::from("relative-worker"),
        PathBuf::from("/usr/libexec/niralis-session-child"),
        PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_millis(200),
        Vec::new(),
    )
    .expect_err("relative path should be rejected");
    assert_eq!(error, SessionError::InvalidWorkerPath);
}

#[test]
fn missing_worker_fails_generically() {
    let launcher = launcher_for("/definitely/missing/niralis-session-worker");
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("missing worker should fail");
    assert_eq!(error, SessionError::WorkerSpawnFailed);
}

#[test]
fn invalid_json_response_is_rejected() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-invalid-json"));
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("invalid json should fail");
    assert_eq!(error, SessionError::WorkerProtocolFailed);
}

#[test]
fn invalid_response_version_is_rejected() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-invalid-version-response"));
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("invalid version should fail");
    assert_eq!(error, SessionError::WorkerProtocolFailed);
}

#[test]
fn mismatched_ready_response_is_rejected() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-mismatched-ready"));
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("mismatched ready should fail");
    assert_eq!(error, SessionError::WorkerProtocolFailed);
}

#[test]
fn timeout_worker_is_killed() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-timeout"));
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("timeout worker should fail");
    assert_eq!(error, SessionError::WorkerTimedOut);
}

#[test]
fn ready_then_hang_times_out() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-ready-then-hang"));
    let error = launcher
        .start_prepared_session_for_test(request())
        .expect_err("ready then hang should time out");
    assert_eq!(error, SessionError::WorkerTimedOut);
}

#[test]
fn authentication_failed_is_reported() {
    let (launcher, _barrier, release) = launcher_with_worker_barrier(env!("CARGO_BIN_EXE_fixture-auth-failed"));
    let error = launcher
        .start_pam_session(
            request(),
            plan(),
            "niralis".to_owned(),
            WorkerSecret::new("secret".to_owned()),
            None,
        )
        .expect_err("auth failure should fail");
    release.join().unwrap();
    assert_eq!(error, SessionError::AuthenticationFailed);
}

#[test]
fn session_failed_is_reported() {
    let (launcher, _barrier, release) = launcher_with_worker_barrier(env!("CARGO_BIN_EXE_fixture-session-failed"));
    let error = launcher
        .start_pam_session(
            request(),
            plan(),
            "niralis".to_owned(),
            WorkerSecret::new("secret".to_owned()),
            None,
        )
        .expect_err("session failure should fail");
    release.join().unwrap();
    assert_eq!(error, SessionError::AuthenticatedSessionFailed);
}

#[test]
fn stale_valid_pam_response_stops_worker_without_deadlock_and_releases_seat() {
    use std::sync::{Arc, mpsc};
    use niralis_protocol::{PamPromptEnvelope, PamPromptResponse, PamPromptResponseEnvelope};
    use niralis_session::{LoginBackendFactory, LoginRequestBinding, LoginSecret, PamConversationTransport, UnauthenticatedLoginRequest, UnboundLoginBackend};
    struct Factory;
    impl LoginBackendFactory for Factory {
        fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, SessionError> { unreachable!("worker handles PAM") }
    }
    struct Stale(Arc<std::sync::atomic::AtomicUsize>);
    impl PamConversationTransport for Stale {
        fn round_trip(&self, p: PamPromptEnvelope) -> Result<PamPromptResponseEnvelope, SessionError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            eprintln!("fixture: valid stale PAM response produced");
            let response = PamPromptResponse::Secret(niralis_protocol::LoginSecret::new("not-a-password".into()));
            let len = response.encoded_len().unwrap();
            let envelope = PamPromptResponseEnvelope {
                protocol_version: p.protocol_version, message_type: "pam_prompt_response".into(),
                connection_id: p.connection_id, connection_epoch: p.connection_epoch, seat: p.seat,
                request_id: p.request_id, transaction_id: "old-transaction".into(),
                conversation_id: p.conversation_id, prompt_id: p.prompt_id, sequence: p.sequence,
                style: p.style, payload_len: len, response,
            };
            assert!(envelope.validate_shape().is_ok());
            Ok(envelope)
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let pid_path = temp.path().join("pid");
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(env!("CARGO_BIN_EXE_fixture-pam-prompt-hang")),
        PathBuf::from("/usr/libexec/niralis-session-child"), PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_secs(2), vec![("NIRALIS_TEST_PID_FILE".into(), pid_path.to_string_lossy().into_owned())],
    ).unwrap();
    launcher.use_supervisor_test_fixture_for_test();
    let admission_dir = launcher.fixture_admission_directory_for_test().expect("fixture admission store");
    let launch = Arc::new(launcher);
    let binding = LoginRequestBinding { connection_id: "conn".into(), connection_epoch: 1, request_id: 1, seat: "seat0".into() };
    let input = UnauthenticatedLoginRequest { expected_launch_mode: niralis_session::SessionExecPlanMode::Traditional, username: "test".into(), session: request().session, attempt_id: 1, launch_plan: Some(plan()), pam_service: Some("niralis".into()), connection: Some(binding) };
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first_calls = calls.clone();
    let (tx, rx) = mpsc::channel();
    let cloned = launch.clone();
    let second_input = input.clone();
    let started = std::time::Instant::now();
    std::thread::spawn(move || { let _ = tx.send(cloned.begin_login_with_conversation(input, LoginSecret::new("placeholder".into()), &Factory, Some(Arc::new(Stale(first_calls))))); });
    let result = rx.recv_timeout(Duration::from_secs(3)).expect("worker protocol failure deadlocked");
    assert_eq!(result, Err(SessionError::WorkerDiedAndWasRecovered));
    assert!(started.elapsed() < Duration::from_secs(3));
    let pid: u32 = std::fs::read_to_string(&pid_path).unwrap().parse().unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists(), "worker must be reaped");
    assert_eq!(std::fs::read_dir(&admission_dir).unwrap().count(), 0);
    let (tx2, rx2) = mpsc::channel();
    let again = launch.clone();
    let second_calls = calls.clone();
    std::thread::spawn(move || { let _ = tx2.send(again.begin_login_with_conversation(second_input, LoginSecret::new("placeholder".into()), &Factory, Some(Arc::new(Stale(second_calls))))); });
    assert_eq!(rx2.recv_timeout(Duration::from_secs(3)).expect("seat not recovered"), Err(SessionError::WorkerDiedAndWasRecovered));
    assert_eq!(std::fs::read_dir(&admission_dir).unwrap().count(), 0);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn pam_disconnect_recovers_and_removes_real_precommit_record() {
    use std::sync::{mpsc, Arc};
    use niralis_protocol::{PamPromptEnvelope, PamPromptResponseEnvelope};
    use niralis_session::{LoginBackendFactory, LoginRequestBinding, LoginSecret, PamConversationTransport, UnauthenticatedLoginRequest, UnboundLoginBackend};
    struct Factory;
    impl LoginBackendFactory for Factory {
        fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, SessionError> { unreachable!() }
    }
    struct Disconnect(Arc<std::sync::atomic::AtomicUsize>);
    impl PamConversationTransport for Disconnect {
        fn round_trip(&self, _: PamPromptEnvelope) -> Result<PamPromptResponseEnvelope, SessionError> { self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst); Err(SessionError::WorkerIoFailed) }
    }
    let temp = tempfile::tempdir().unwrap();
    let pid_path = temp.path().join("pid");
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(env!("CARGO_BIN_EXE_fixture-pam-prompt-hang")),
        PathBuf::from("/usr/libexec/niralis-session-child"), PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_secs(2), vec![("NIRALIS_TEST_PID_FILE".into(), pid_path.to_string_lossy().into_owned())],
    ).unwrap();
    launcher.use_supervisor_test_fixture_for_test();
    let admission = launcher.fixture_admission_directory_for_test().expect("fixture store");
    let launch = Arc::new(launcher);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for i in 1..=3 {
        let input = UnauthenticatedLoginRequest { expected_launch_mode: niralis_session::SessionExecPlanMode::Traditional,
            username: "test".into(), session: request().session, attempt_id: i,
            launch_plan: Some(plan()), pam_service: Some("niralis".into()),
            connection: Some(LoginRequestBinding { connection_id: format!("connection-{i}"), connection_epoch: i, request_id: 1, seat: "seat0".into() }),
        };
        let (tx, rx) = mpsc::channel();
        let cloned = launch.clone();
        let observed = calls.clone();
        std::thread::spawn(move || { let _ = tx.send(cloned.begin_login_with_conversation(input, LoginSecret::new("placeholder".into()), &Factory, Some(Arc::new(Disconnect(observed))))); });
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).expect("disconnect hung"), Err(SessionError::WorkerDiedAndWasRecovered));
        assert_eq!(std::fs::read_dir(&admission).unwrap().count(), 0);
        let pid: u32 = std::fs::read_to_string(&pid_path).unwrap().parse().unwrap();
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
}
