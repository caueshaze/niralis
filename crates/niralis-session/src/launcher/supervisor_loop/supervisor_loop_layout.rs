/// Test-only entry point used by the root sacrificial-VT harness.  It invokes
/// the same administrative coordinator as the recovery socket, while the host
/// implementation is supplied by the test instead of Linux production I/O.
#[cfg(all(test, feature = "vt-integration-tests"))]
pub(crate) fn dispatch_recovery_admin_for_test(
    ledger: PersistentRecoveryLedger,
    host: RecoveryAdminHostRef,
    request: crate::RecoveryAdminRequest,
) -> (crate::RecoveryAdminResponse, bool, PersistentRecoveryLedger) {
    let requested_seat = match &request {
        crate::RecoveryAdminRequest::QueryStartup => String::new(),
        crate::RecoveryAdminRequest::QueryProfile { ref binding } => binding.seat.clone(),
        crate::RecoveryAdminRequest::InspectVt { seat, .. }
        | crate::RecoveryAdminRequest::RetryVtDisallocate { seat, .. } => seat.clone(),
    };
    let ledger = Arc::new(Mutex::new(ledger));
    let mut state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(LinuxSupervisorRecoveryProvider),
        host,
        Some(ledger.clone()),
        None,
    );
    let response = state.recovery_admin(request).expect("fixture coordinator");
    let published_free = state.admission.is_free(&requested_seat);
    drop(state);
    let ledger = Arc::try_unwrap(ledger)
        .expect("fixture ledger sole owner")
        .into_inner()
        .expect("fixture ledger mutex");
    (response, published_free, ledger)
}

#[cfg(all(test, feature = "supervisor-test-fixtures"))]
mod admin_tests;

#[cfg(test)]
mod cancellation_fixtures;
#[cfg(test)]
mod v129_recovery_tests;
#[cfg(test)]
pub(in crate::launcher) use cancellation_fixtures::{
    p4_cancel_reserve_supervisor, p4_error_supervisor, p5_pending_supervisor,
    PendingFixtureOutcome,
};

#[cfg(test)]
mod cancellation_reservation_tests;
