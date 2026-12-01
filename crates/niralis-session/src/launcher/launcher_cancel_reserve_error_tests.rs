#[test]
fn cancel_in_flight_reserve_after_rename_is_indeterminate() {
    let mut h = setup_flow_harness("pam_hang", SupervisorFixtureBoundaryMode::AlreadyEmpty);
    let records = h._dir.path().join("p4-reserve-records");
    let mut store = PreCommitRuntimeStore::open(&records, h._dir.path().join("p4-reserve.lock")).unwrap();
    store.fail_after_reserved_rename = true;
    let (cancel, handle) = AttemptCancelState::new(AttemptCancelIdentity::new(92, 92).unwrap());
    h.launcher.supervisor = Arc::new(supervisor_loop::p4_cancel_reserve_supervisor(handle, Arc::new(Mutex::new(store))));
    let result = h.launcher.begin_login_with_cancel(sample_request(92, 92, "seat0"), LoginSecret::new("pw".into()), &OkFactory, cancel.clone());
    assert_eq!(result, Err(SessionError::WorkerRecoveryIncomplete));
    assert_eq!(cancel.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    assert_eq!(fs::read_dir(&records).unwrap().count(), 1);
    assert!(!h.pid_path.exists());
}
