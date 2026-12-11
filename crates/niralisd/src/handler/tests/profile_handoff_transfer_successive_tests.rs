use super::*;

fn starttime(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    stat.rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .nth(19)
        .unwrap()
        .to_owned()
}

#[test]
fn successive_logins_same_supervisor_rollback_then_handoff() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture binary path");
    let unbound =
        niralis_session::profile_supervisor_candidate::prestart_fixture(Path::new(&exe)).unwrap();
    let pid = unbound.pid().unwrap();
    let boot = starttime(pid);
    let coordinator = ProfileSupervisorCoordinator::from_transfer_arbiter_fixture(unbound);
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        PamWorkerLoginBackend::new(launcher.clone(), "niralis".into()),
        StubUserDirectory::default(),
        env.catalog.clone(),
        coordinator,
    );
    let login = |request_id: u64, bogus_session: bool| {
        let authority = test_authority();
        let mut binding = binding_from(&authority);
        binding.request_id = request_id;
        let state = crate::handler::transactions::begin(&handler.transactions, &binding).unwrap();
        let response = handle_login_with_mode_and_binding(
            &handler,
            "fixture".into(),
            "pw".into(),
            if bogus_session {
                "nonexistent-session".into()
            } else {
                env.public_id.clone()
            },
            LaunchModeSelector::TrustedProfile {
                profile_id: "niri-direct".into(),
            },
            Some(binding),
            None,
        );
        (response, state)
    };
    // First attempt resolves no session: post-intent no-capture rollback must
    // return the supervisor to Idle (same child process, same starttime).
    let (first, first_state) = login(9101, true);
    assert_eq!(first, crate::handler::login::session_unavailable());
    assert_ne!(first_state.phase(), AttemptCancelPhase::Committed);
    assert_eq!(starttime(pid), boot);
    // Second attempt on the same handler/supervisor commits via handoff.
    let (second, second_state) = login(9102, false);
    assert!(
        matches!(second, NiralisResponse::LoginOk { .. }),
        "{second:?}"
    );
    assert_eq!(second_state.phase(), AttemptCancelPhase::Committed);
    assert_eq!(starttime(pid), boot);
    assert_eq!(unsafe { libc::kill(pid as i32, 0) }, 0);
    drop(handler);
    drop(launcher);
    // Coordinator drop tears the persistent child down with the handler.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::fs::metadata(format!("/proc/{pid}")).is_ok() && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
}
