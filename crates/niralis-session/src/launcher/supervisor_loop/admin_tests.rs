use super::*;
use crate::launcher::recovery_admin_host::{
    ControlledRecoveryAdminEvent, ControlledRecoveryAdminHost, RecoveryAdminBoundaryFacts,
};
use tempfile::tempdir;

fn provenance() -> crate::VtBusyProvenance {
    crate::VtBusyProvenance {
        target_vt: 2,
        observed_active_vt: Some(7),
        target_is_foreground: Some(false),
        target_device: None,
        visible_holders: Vec::new(),
        holders_truncated: false,
        inspection_failures: Vec::new(),
        classification: crate::VtBusyClassification::KernelBusyUnattributed,
        captured_at_boottime_ns: 1,
    }
}

fn record() -> PersistentRecoveryRecord {
    let boot = current_boot_id().unwrap();
    PersistentRecoveryRecord {
        format_version: RECOVERY_FORMAT_VERSION,
        lifecycle_id: "admin-fixture".into(),
        sequence: 1,
        created_at_unix: 1,
        created_boot_id: boot.clone(),
        last_updated_boot_id: boot.clone(),
        state: "quarantined".into(),
        uid: 1000,
        gid: 1000,
        username: "fixture".into(),
        session_name: "fixture".into(),
        seat: "seat0".into(),
        seat_generation: 1,
        worker_pid: 999_991,
        launcher_pid: 999_992,
        launcher_starttime: Some(1),
        launcher_executable: Some((1, 1)),
        worker_starttime: Some(1),
        worker_executable: Some((1, 1)),
        worker_cgroup: None,
        leader_pid: None,
        leader_starttime: None,
        leader_executable: None,
        payload_unit: None,
        transient: Some(true),
        invocation_id: Some("00000000000000000000000000000000".into()),
        object_path: None,
        control_group: None,
        slice: None,
        logind_session_id: Some("none".into()),
        logind_object_path: None,
        console_identity: DurableConsoleIdentity::VtBacked(DurableVtContext {
            schema_version: 1,
            boot_id: boot,
            seat: "seat0".into(),
            seat_generation: 1,
            lifecycle_id: "admin-fixture".into(),
            logind_owner: "fixture-owner".into(),
            target: DurableVtEndpoint {
                number: 2,
                tty: DurableTtyIdentity {
                    sysfs_path: "/sys/class/tty/tty2".into(),
                    major: 4,
                    minor: 2,
                },
            },
            previous: DurableVtEndpoint {
                number: 7,
                tty: DurableTtyIdentity {
                    sysfs_path: "/sys/class/tty/tty7".into(),
                    major: 4,
                    minor: 7,
                },
            },
        }),
        target_vt: Some(2),
        previous_vt: Some(7),
        pam_status: "fixture".into(),
        operation_ledger: DurableOperationLedger {
            payload_kill: DurableOperationState::Confirmed { attempt_id: 1 },
            supervisor_unref: DurableOperationState::Confirmed { attempt_id: 2 },
            ..Default::default()
        },
        quarantine_reason: Some("vt_disallocate_busy".into()),
        vt_cleanup_snapshot: None,
        vt_busy_provenance: Some(provenance()),
        vt_recovery_attempts: Vec::new(),
    }
}

fn state(
    host: Arc<ControlledRecoveryAdminHost>,
) -> (SupervisorLoopState, Arc<Mutex<PersistentRecoveryLedger>>) {
    state_with(host, record())
}

fn state_with(
    host: Arc<ControlledRecoveryAdminHost>,
    record: PersistentRecoveryRecord,
) -> (SupervisorLoopState, Arc<Mutex<PersistentRecoveryLedger>>) {
    let dir = tempdir().unwrap();
    let records = dir.keep().join("records");
    let ledger =
        PersistentRecoveryLedger::open(&records, records.parent().unwrap().join("lock")).unwrap();
    let ledger = Arc::new(Mutex::new(ledger));
    ledger.lock().unwrap().create(record).unwrap();
    let provider = Arc::new(SupervisorFixtureRecoveryProvider::successful());
    (
        SupervisorLoopState::new(
            SeatRegistry::default(),
            provider,
            host,
            Some(ledger.clone()),
            None,
        ),
        ledger,
    )
}

fn host(
    disallocate: Result<(), SupervisorRecoveryError>,
    runtime: Result<(), SupervisorRecoveryError>,
) -> Arc<ControlledRecoveryAdminHost> {
    Arc::new(ControlledRecoveryAdminHost {
        boundary: RecoveryAdminBoundaryFacts::Absent,
        vt: SupervisorVtIdentity {
            seat: "seat0".into(),
            number: 2,
            previous: CapturedPreviousVt { number: 7 },
            device_major: 4,
            device_minor: 2,
            execution_context: Some(fixture_execution_context()),
        },
        before: provenance(),
        after: provenance(),
        disallocate,
        runtime,
        events: Mutex::new(Vec::new()),
    })
}

fn fixture_execution_context() -> crate::launcher::seat_execution::ValidatedSeatExecutionContext {
    use crate::launcher::seat_execution::{
        SeatConsoleBinding, SeatDeviceClass, SeatDeviceIdentity, TtyDeviceIdentity,
        ValidatedSeatDeviceInventory, ValidatedSeatExecutionContext, ValidatedVtBinding,
    };
    let generation = crate::launcher::seat_discovery::SeatDiscoveryGeneration(1);
    let device = SeatDeviceIdentity {
        class: SeatDeviceClass::Tty,
        major: 4,
        minor: 2,
        sysfs_path: "/sys/class/tty/tty2".into(),
        seat: "seat0".into(),
        discovery_generation: generation,
    };
    let inventory = ValidatedSeatDeviceInventory::new(
        "seat0".into(),
        1,
        "fixture-owner".into(),
        generation,
        vec![device],
    )
    .unwrap();
    let binding = ValidatedVtBinding::new(
        "seat0".into(),
        1,
        2,
        TtyDeviceIdentity {
            major: 4,
            minor: 2,
            sysfs_path: "/sys/class/tty/tty2".into(),
        },
        "admin-fixture".into(),
        current_boot_id().unwrap(),
        "fixture-owner".into(),
        generation,
    )
    .unwrap();
    ValidatedSeatExecutionContext::new(
        "seat0".into(),
        1,
        "admin-fixture".into(),
        SeatConsoleBinding::VtBacked(binding),
        inventory,
    )
    .unwrap()
}

fn host_with_boundary(boundary: RecoveryAdminBoundaryFacts) -> Arc<ControlledRecoveryAdminHost> {
    let host = host(Ok(()), Ok(()));
    Arc::new(ControlledRecoveryAdminHost {
        boundary,
        vt: host.vt.clone(),
        before: host.before.clone(),
        after: host.after.clone(),
        disallocate: host.disallocate.clone(),
        runtime: host.runtime.clone(),
        events: Mutex::new(Vec::new()),
    })
}

fn host_with_provenance(before: crate::VtBusyProvenance) -> Arc<ControlledRecoveryAdminHost> {
    let host = host(Ok(()), Ok(()));
    Arc::new(ControlledRecoveryAdminHost {
        boundary: RecoveryAdminBoundaryFacts::Absent,
        vt: host.vt.clone(),
        before,
        after: host.after.clone(),
        disallocate: host.disallocate.clone(),
        runtime: host.runtime.clone(),
        events: Mutex::new(Vec::new()),
    })
}

fn request() -> crate::RecoveryAdminRequest {
    crate::RecoveryAdminRequest::RetryVtDisallocate {
        seat: "seat0".into(),
        record_id: "admin-fixture".into(),
        record_sequence: 1,
        acknowledge_indeterminate: None,
    }
}

include!("admin_tests_cases.rs");
include!("admin_tests_effects.rs");

#[path = "d2_ledger_observation_tests.rs"]
mod d2_ledger_observation_tests;
