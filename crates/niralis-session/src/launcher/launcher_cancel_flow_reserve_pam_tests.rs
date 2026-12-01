struct FlowHarness {
    _dir: tempfile::TempDir,
    records_dir: PathBuf,
    provider: Arc<SupervisorFixtureRecoveryProvider>,
    launcher: WorkerSessionLauncher,
    pid_path: PathBuf,
    listener: UnixListener,
}

fn setup_flow_harness(scenario: &str, mode: SupervisorFixtureBoundaryMode) -> FlowHarness {
    let dir = tempfile::tempdir().unwrap();
    let ledger =
        PersistentRecoveryLedger::open(dir.path().join("ledger"), dir.path().join("ledger.lock"))
            .unwrap();
    let records_dir = dir.path().join("records");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&records_dir, dir.path().join("admission.lock")).unwrap(),
    ));
    let mut provider = SupervisorFixtureRecoveryProvider::successful();
    provider.mode = mode;
    if matches!(mode, SupervisorFixtureBoundaryMode::EbusyQuarantine) {
        provider.vt_result = Err(SupervisorRecoveryError::VtDisallocateBusy);
    }
    let provider = Arc::new(provider);
    let sock_path = dir.path().join("cancel-ctl.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let pid_path = dir.path().join("worker.pid");
    let worker_script = create_cancel_worker_script(dir.path());
    let env = vec![
        (CANCEL_WORKER_ENV.into(), "1".into()),
        (CANCEL_SOCKET_ENV.into(), sock_path.to_string_lossy().into_owned()),
        (CANCEL_SCENARIO_ENV.into(), scenario.into()),
        (CANCEL_PID_FILE_ENV.into(), pid_path.to_string_lossy().into_owned()),
    ];
    let mut launcher = WorkerSessionLauncher::new_persistent_with_precommit_provider_for_test(
        worker_script,
        dir.path().join("child"),
        dir.path().join("probe"),
        Duration::from_secs(5),
        env,
        Arc::clone(&provider),
        ledger,
        store,
    )
    .unwrap();
    launcher.use_inherited_supervisor_control_for_test();
    FlowHarness {
        _dir: dir,
        records_dir,
        provider,
        launcher,
        pid_path,
        listener,
    }
}

fn read_ctl_line(listener: &UnixListener) -> String {
    let (stream, _) = listener.accept().unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line
}

#[test]
fn cancel_in_flight_and_post_reserve_pre_spawn_roll_back_synchronously() {
    for in_flight in [true, false] {
        let h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let slot = if in_flight {
            &h.launcher.test_cancel_hooks.reserve_in_flight
        } else {
            &h.launcher.test_cancel_hooks.post_reserve
        };
        *slot.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        let (cancel, handle) =
            AttemptCancelState::new(AttemptCancelIdentity::new(1, 20).unwrap());
        let cancel_copy = cancel.clone();
        let req = sample_request(1, 20, "seat0");
        let binding = req.connection.clone().unwrap();
        std::thread::scope(|scope| {
            let launcher_ref = &h.launcher;
            let records_dir = &h.records_dir;
            let actor = scope.spawn(move || {
                entered_rx.recv().unwrap();
                assert_eq!(fs::read_dir(records_dir).unwrap().count(), 1);
                assert!(launcher_ref.cancel_login(&binding));
                assert_eq!(handle.request_cancel(), CancellationRequest::AlreadyRequested);
                release_tx.send(()).unwrap();
            });
            let res = h.launcher.begin_login_with_cancel(
                req,
                LoginSecret::new("pw".into()),
                &OkFactory,
                cancel_copy,
            );
            assert_eq!(res, Err(SessionError::LoginCancelled));
            actor.join().unwrap();
        });
        assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert!(!h.pid_path.exists());
        assert_eq!(fs::read_dir(&h.records_dir).unwrap().count(), 0);
        assert_eq!(h.launcher.seat_generation("seat0"), Some(2));

        let (retry_tx, retry_rx) = mpsc::sync_channel(0);
        let req2 = sample_request(2, 21, "seat0");
        let (cancel2, handle2) =
            AttemptCancelState::new(AttemptCancelIdentity::new(2, 21).unwrap());
        *h.launcher.test_cancel_hooks.post_reserve.lock().unwrap() = Some(Box::new(move || {
            retry_tx.send(()).unwrap();
        }));
        std::thread::scope(|scope| {
            let canceller = scope.spawn(move || {
                retry_rx.recv().unwrap();
                assert_eq!(handle2.request_cancel(), CancellationRequest::Accepted);
            });
            assert_eq!(
                h.launcher.begin_login_with_cancel(
                    req2,
                    LoginSecret::new("pw".into()),
                    &OkFactory,
                    cancel2,
                ),
                Err(SessionError::LoginCancelled)
            );
            canceller.join().unwrap();
        });
        assert_eq!(h.launcher.seat_generation("seat0"), Some(3));
    }
}

#[test]
fn cancel_interrupts_blocked_pam_conversation_kills_worker_and_recovers_seat() {
    struct BlockingPam {
        entered_tx: mpsc::SyncSender<()>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        cancelled: AtomicBool,
        release_tx: Mutex<Option<mpsc::SyncSender<()>>>,
    }
    impl PamConversationTransport for BlockingPam {
        fn round_trip(
            &self,
            _prompt: PamPromptEnvelope,
        ) -> Result<PamPromptResponseEnvelope, SessionError> {
            self.entered_tx.send(()).unwrap();
            let _ = self.release_rx.lock().unwrap().recv();
            Err(SessionError::WorkerIoFailed)
        }
        fn cancel(&self) {
            self.cancelled.store(true, Ordering::SeqCst);
            self.release_tx.lock().unwrap().take();
        }
    }

    let h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (_hold_tx, release_rx) = mpsc::sync_channel::<()>(0);
    let transport = Arc::new(BlockingPam {
        entered_tx,
        release_rx: Mutex::new(release_rx),
        cancelled: AtomicBool::new(false),
        release_tx: Mutex::new(Some(_hold_tx)),
    });
    let transport_ref = Arc::clone(&transport);
    let req = sample_request(3, 30, "seat0");
    let binding = req.connection.clone().unwrap();
    let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(3, 30).unwrap());
    let cancel_copy = cancel.clone();

    std::thread::scope(|scope| {
        let listener = &h.listener;
        let launcher_ref = &h.launcher;
        let actor = scope.spawn(move || {
            let line = read_ctl_line(listener);
            assert!(line.starts_with("pam_prompt_sent "));
            entered_rx.recv().unwrap();
            assert!(launcher_ref.cancel_login(&binding));
            assert_eq!(handle.request_cancel(), CancellationRequest::AlreadyRequested);
        });
        let res = h.launcher.begin_login_with_conversation_and_cancel(
            req,
            LoginSecret::new("pw".into()),
            &OkFactory,
            Some(transport),
            cancel_copy,
        );
        assert_eq!(res, Err(SessionError::LoginCancelled));
        actor.join().unwrap();
    });
    assert!(transport_ref.cancelled.load(Ordering::SeqCst));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryCompleted);
    let pid: u32 = fs::read_to_string(&h.pid_path).unwrap().trim().parse().unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    assert_eq!(fs::read_dir(&h.records_dir).unwrap().count(), 0);
}
