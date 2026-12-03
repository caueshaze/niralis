#[test]
fn controlled_ebusy_updates_real_ledger_without_linux_host_access() {
    let host = host(Err(SupervisorRecoveryError::VtDisallocateBusy), Ok(())); let (mut state, ledger) = state(host.clone());
    assert!(matches!(state.recovery_admin(request()).unwrap(), crate::RecoveryAdminResponse::RetryAccepted { .. }));
    let record = ledger.lock().unwrap().records.get("admin-fixture").unwrap().clone();
    assert!(matches!(record.operation_ledger.vt_disallocate, DurableVtFinalizationState::NotStarted));
    assert!(matches!(record.vt_recovery_attempts.last().unwrap().state, crate::VtRecoveryAttemptState::Failed { errno } if errno == libc::EBUSY));
    assert_eq!(host.events(), vec![ControlledRecoveryAdminEvent::Boundary, ControlledRecoveryAdminEvent::PersistedVtIdentity, ControlledRecoveryAdminEvent::InspectVt, ControlledRecoveryAdminEvent::DisallocateVtOnce, ControlledRecoveryAdminEvent::InspectVt]);
}
#[test]
fn controlled_success_removes_record_and_publishes_free_last() {
    let host = host(Ok(()), Ok(())); let (mut state, ledger) = state(host.clone());
    assert!(matches!(state.recovery_admin(request()).unwrap(), crate::RecoveryAdminResponse::RetryAccepted { .. }));
    assert!(ledger.lock().unwrap().records.is_empty()); assert!(state.admission.is_free("seat0"));
    assert_eq!(host.events().last(), Some(&ControlledRecoveryAdminEvent::RuntimeRelease));
}
#[test]
fn controlled_runtime_failure_keeps_resolved_record_and_quarantine() {
    let host = host(Ok(()), Err(SupervisorRecoveryError::BusUnavailable)); let (mut state, ledger) = state(host.clone());
    assert!(matches!(state.recovery_admin(request()).unwrap(), crate::RecoveryAdminResponse::Rejected { .. }));
    let record = ledger.lock().unwrap().records.get("admin-fixture").unwrap().clone();
    assert_eq!(record.state, "record_resolved"); assert!(matches!(record.operation_ledger.runtime_release, DurableOperationState::Failed { .. })); assert!(!state.admission.is_free("seat0"));
    assert_eq!(host.events().last(), Some(&ControlledRecoveryAdminEvent::RuntimeRelease));
}
fn assert_boundary_fact_blocks(fact: RecoveryAdminBoundaryFacts) {
    let host = host_with_boundary(fact); let (mut state, ledger) = state(host.clone());
    assert!(matches!(state.recovery_admin(request()).unwrap(), crate::RecoveryAdminResponse::Rejected { .. }));
    assert!(ledger.lock().unwrap().records.contains_key("admin-fixture")); assert_eq!(host.events(), vec![ControlledRecoveryAdminEvent::Boundary]);
}
#[test] fn boundary_populated_blocks_before_ioctl() { assert_boundary_fact_blocks(RecoveryAdminBoundaryFacts::Populated); }
#[test] fn worker_alive_blocks_before_ioctl() { assert_boundary_fact_blocks(RecoveryAdminBoundaryFacts::WorkerAlive); }
#[test] fn launcher_alive_blocks_before_ioctl() { assert_boundary_fact_blocks(RecoveryAdminBoundaryFacts::LauncherAlive); }
