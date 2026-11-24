#[test]
#[ignore = "requires an explicitly authorized local systemd integration host"]
fn real_divergent_invocation_id_is_rejected_without_kill_and_quarantined_by_inventory() {
    let scope = SystemdScopeFixture::start(true).expect("sacrificial scope");
    let connection = zbus::blocking::connection::Builder::system()
        .unwrap()
        .build()
        .unwrap();
    let path = resolve_invocation(&connection, &scope.invocation)
        .unwrap()
        .unwrap();
    let before = read_unit_observation(&connection, &path).unwrap();
    let mut divergent = scope.invocation.clone();
    let first = if divergent.starts_with('1') { "2" } else { "1" };
    divergent.replace_range(0..1, first);
    assert!(resolve_invocation(&connection, &divergent)
        .unwrap()
        .is_none());
    let identity = crate::PayloadScopeIdentity {
        unit_name: scope.unit.clone(),
        invocation_id: divergent.clone(),
        expected_uid: scope.expected_uid,
        logind_session_id: crate::LogindSessionId::new("systemd-integration".to_owned()).unwrap(),
    };
    let leader = SupervisorLeaderPidfd::open(scope.leader_pid).unwrap();
    let descendant = SupervisorLeaderPidfd::open(scope.descendant_pid.unwrap()).unwrap();
    assert!(matches!(
        LivePinnedInvocationUnit::acquire(
            identity.clone(),
            scope.leader_pid,
            std::process::id(),
            std::process::id(),
            &leader
        ),
        Err(SupervisorRecoveryError::InvalidPayloadIdentity)
    ));
    let mut record = matching_scope_record(&scope);
    record.invocation_id = Some(divergent);
    let boot = BootIdentity::parse(record.created_boot_id.clone()).unwrap();
    let authority = SameBootRecoveryAuthority::from_record(&boot, &record).unwrap();
    assert!(matches!(
        RecoveryPinnedInvocationUnit::rehydrate(
            identity,
            std::process::id(),
            std::process::id(),
            &authority,
            &record
        ),
        Err(SupervisorRecoveryError::BoundaryIdentityChanged)
    ));
    assert_eq!(
        inventory_unknown_payload_scopes(&[record]).unwrap(),
        UnknownScopeInventory::GlobalQuarantine
    );
    assert!(!leader.observed_dead().unwrap());
    assert!(!descendant.observed_dead().unwrap());
    let after_path = resolve_invocation(&connection, &scope.invocation)
        .unwrap()
        .unwrap();
    assert_eq!(
        before,
        read_unit_observation(&connection, &after_path).unwrap()
    );
}
