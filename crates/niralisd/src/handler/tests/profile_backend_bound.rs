#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn arbitrary_fixture_fd_cannot_satisfy_bound_profile_plan_precondition() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(501);
    let state = transactions::begin(&table, &req).unwrap();
    let mut ctx = context(&fx.public_id);
    ctx.attempt_id = state.identity().attempt_id;
    let operation = niralis_session::next_cancel_operation_id();
    state.begin_operation(operation).unwrap();
    let fd = tempfile::tempfile().unwrap().into();
    state.complete_executable_capture(operation, fd, [7; 32]).unwrap();
    assert!(!state.has_prepared_executable(&fx.prepared));
    transactions::bind_launch_for_attempt(&table, &req, &ctx, &fx.prepared, Some(&state)).unwrap();
    let consumed = transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();
    consumed.authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req), &ctx).unwrap();
    let attempt = LoginAttempt {
        cancel: Some(state), username: "test".into(), password: Zeroizing::new("fixture".into()),
        session: fx.catalog.entries()[0].session.clone(), launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None, prepared_launch: Some(fx.prepared.clone()), consumed_binding: Some(consumed),
        attempt_id: ctx.attempt_id, seat_generation: ctx.seat_generation,
        connection: Some(req), conversation: None,
    };
    assert_eq!(attempt.exec_plan().unwrap_err(), LoginBackendError::InfrastructureFailed);
    // Rejection happens before consuming the existing one-shot binding.
    assert!(attempt.contract_exec_plan().is_ok());
}
