fn sample_request(request_id: u64, attempt_id: u64, seat: &str) -> UnauthenticatedLoginRequest {
    UnauthenticatedLoginRequest { expected_launch_mode: crate::SessionExecPlanMode::Traditional,
        username: "test-user".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
        attempt_id,
        launch_plan: Some(SessionExecPlan::traditional(
            b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
            b"/bin/true".to_vec(),
            vec![b"true".to_vec()],
        )),
        pam_service: Some("niralis".into()),
        connection: Some(LoginRequestBinding {
            connection_id: format!("conn-{request_id}"),
            connection_epoch: 1,
            request_id,
            seat: seat.into(),
        }),
    }
}

struct OkFactory;
impl LoginBackendFactory for OkFactory {
    fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, SessionError> {
        struct Auth;
        impl UnboundLoginBackend for Auth {
            fn authenticate(
                self: Box<Self>,
                req: &UnauthenticatedLoginRequest,
                _secret: LoginSecret,
            ) -> Result<String, SessionError> {
                Ok(req.username.clone())
            }
        }
        Ok(Box::new(Auth))
    }
}

#[test]
fn default_session_launcher_trait_never_ignores_cancel_handle() {
    struct IgnoreLauncher(Arc<AtomicUsize>);
    impl SessionLauncher for IgnoreLauncher {
        fn begin_login(
            &self,
            request: UnauthenticatedLoginRequest,
            _secret: LoginSecret,
            _factory: &dyn LoginBackendFactory,
        ) -> Result<StartedSession, SessionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(StartedSession {
                username: request.username,
                session: request.session,
            })
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let launcher = IgnoreLauncher(Arc::clone(&calls));
    let (cancel, _handle) =
        AttemptCancelState::new(AttemptCancelIdentity::new(1, 2).unwrap());
    let result = launcher.begin_login_with_cancel(
        sample_request(1, 2, "seat0"),
        LoginSecret::new("pw".into()),
        &OkFactory,
        cancel.clone(),
    );
    assert_eq!(result, Err(SessionError::WorkerProtocolFailed));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryFailed);
}

#[test]
fn mock_launcher_honors_cancel_before_and_during_auth_and_rejects_mismatch() {
    let req = sample_request(7, 11, "seat0");
    let (mismatch, _) = AttemptCancelState::new(AttemptCancelIdentity::new(8, 11).unwrap());
    assert_eq!(
        MockSessionLauncher.begin_login_with_cancel(
            req.clone(),
            LoginSecret::new("pw".into()),
            &OkFactory,
            mismatch.clone(),
        ),
        Err(SessionError::WorkerProtocolFailed)
    );
    assert_eq!(mismatch.phase(), AttemptCancelPhase::RecoveryFailed);

    let (precancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(7, 11).unwrap());
    assert_eq!(handle.request_cancel(), CancellationRequest::Accepted);
    let auth_calls = Arc::new(AtomicUsize::new(0));
    struct CountingFactory(Arc<AtomicUsize>);
    impl LoginBackendFactory for CountingFactory {
        fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, SessionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            OkFactory.create_unbound()
        }
    }
    assert_eq!(
        MockSessionLauncher.begin_login_with_cancel(
            req.clone(),
            LoginSecret::new("pw".into()),
            &CountingFactory(Arc::clone(&auth_calls)),
            precancel.clone(),
        ),
        Err(SessionError::LoginCancelled)
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    assert_eq!(precancel.phase(), AttemptCancelPhase::RecoveryCompleted);

    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    struct BarrierFactory {
        entered_tx: mpsc::SyncSender<()>,
        release_rx: Mutex<mpsc::Receiver<()>>,
    }
    impl LoginBackendFactory for BarrierFactory {
        fn create_unbound(&self) -> Result<Box<dyn UnboundLoginBackend>, SessionError> {
            self.entered_tx.send(()).unwrap();
            self.release_rx.lock().unwrap().recv().unwrap();
            OkFactory.create_unbound()
        }
    }
    let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(7, 11).unwrap());
    let factory = BarrierFactory {
        entered_tx,
        release_rx: Mutex::new(release_rx),
    };
    let cancel_clone = cancel.clone();
    std::thread::scope(|scope| {
        let actor = scope.spawn(move || {
            entered_rx.recv().unwrap();
            assert_eq!(handle.request_cancel(), CancellationRequest::Accepted);
            release_tx.send(()).unwrap();
        });
        assert_eq!(
            MockSessionLauncher.begin_login_with_cancel(
                req,
                LoginSecret::new("pw".into()),
                &factory,
                cancel_clone,
            ),
            Err(SessionError::LoginCancelled)
        );
        actor.join().unwrap();
    });
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
}

#[test]
fn worker_launcher_rejects_mismatch_and_precancel_without_reserve_or_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let ledger =
        PersistentRecoveryLedger::open(dir.path().join("ledger"), dir.path().join("ledger.lock"))
            .unwrap();
    let store_dir = dir.path().join("records");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&store_dir, dir.path().join("admission.lock")).unwrap(),
    ));
    let spawn_marker = dir.path().join("spawned");
    let worker_script = dir.path().join("worker.sh");
    fs::write(&worker_script, format!("#!/bin/sh\n: > '{}'\n", spawn_marker.display())).unwrap();
    fs::set_permissions(&worker_script, fs::Permissions::from_mode(0o700)).unwrap();

    let launcher = WorkerSessionLauncher::new_persistent_with_precommit_store_for_test(
        worker_script,
        dir.path().join("child"),
        dir.path().join("probe"),
        Duration::from_secs(2),
        Vec::new(),
        ledger,
        store,
    )
    .unwrap();
    assert_eq!(launcher.seat_generation("seat0"), None);

    let (mismatch, _) = AttemptCancelState::new(AttemptCancelIdentity::new(9, 12).unwrap());
    assert_eq!(
        launcher.begin_login_with_cancel(
            sample_request(8, 12, "seat0"),
            LoginSecret::new("pw".into()),
            &OkFactory,
            mismatch.clone(),
        ),
        Err(SessionError::WorkerProtocolFailed)
    );
    assert_eq!(mismatch.phase(), AttemptCancelPhase::RecoveryFailed);

    let (precancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(8, 12).unwrap());
    assert_eq!(handle.request_cancel(), CancellationRequest::Accepted);
    assert_eq!(
        launcher.begin_login_with_cancel(
            sample_request(8, 12, "seat0"),
            LoginSecret::new("pw".into()),
            &OkFactory,
            precancel.clone(),
        ),
        Err(SessionError::LoginCancelled)
    );
    assert_eq!(precancel.phase(), AttemptCancelPhase::RecoveryCompleted);
    assert_eq!(launcher.seat_generation("seat0"), None);
    assert!(!spawn_marker.exists());
    assert_eq!(fs::read_dir(&store_dir).unwrap().count(), 0);
}
