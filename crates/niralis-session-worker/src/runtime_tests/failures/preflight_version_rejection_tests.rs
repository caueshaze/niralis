use super::*;

#[test]
fn worker_rejects_old_and_future_versions_before_nss_or_pam() {
    for version in [0, 15, 16, niralis_session::WORKER_PROTOCOL_VERSION + 1] {
    let mut old = request();
    old.version = version;
    let mut reader = Cursor::new(format!("{}\n", serde_json::to_string(&old).unwrap()));
    let mut writer = Vec::new();
    let state = TrackingState::default();
    let result = run_worker_process_with_dependencies(
        &mut reader,
        &mut writer,
        WorkerDependencies {
            authenticator_factory: &StubFactory {
                state: state.clone(),
                auth_result: Ok(()),
                open_ok: true,
                open_panics: false,
                pam_username: "caue",
            },
            identity_resolver: &StubIdentityResolver {
                state: state.clone(),
                result: Ok(identity()),
                last_username: Arc::new(Mutex::new(None)),
            },
            supplementary_groups_resolver: &StubGroupsResolver {
                state: state.clone(),
                result: Ok(vec![]),
                last_username: Arc::new(Mutex::new(None)),
            },
            session_child_runner_factory: &StubChildFactory {
                state: state.clone(),
                result: Ok(()),
            },
            logind_resolver: &StubLogind::default(),
            virtual_terminal_allocator: &StubVtAllocator,
            runtime_dir_validator: &StubRuntimeDirValidator,
            selinux_context_manager: &StubSelinux,
            payload_scope_manager: &StubPayloadScopeManager,
            launch_phase_gate: &crate::runtime::NoopLaunchPhaseGate,
        },
    );
    assert!(result.is_err());
    let response: WorkerEnvelope<WorkerResponse> =
        serde_json::from_slice(&writer[..writer.len() - 1]).unwrap();
    assert!(matches!(
        response.message,
        WorkerResponse::Rejected {
            code: niralis_session::WorkerErrorCode::UnsupportedVersion
        }
    ));
    assert_eq!(state.authenticate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.child_calls.load(Ordering::SeqCst), 0);
    }
}
