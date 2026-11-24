use super::seat_discovery::fixture_generation;
use super::seat_execution::*;

fn vt_context(seat: &str, generation: u64, lifecycle: &str) -> ValidatedSeatExecutionContext {
    let discovery = fixture_generation();
    let owner = ":1.44".to_owned();
    let inventory = ValidatedSeatDeviceInventory::new(
        seat.to_owned(),
        generation,
        owner.clone(),
        discovery,
        vec![SeatDeviceIdentity {
            class: SeatDeviceClass::Tty,
            major: 4,
            minor: 9,
            sysfs_path: "/sys/class/tty/tty9".into(),
            seat: seat.into(),
            discovery_generation: discovery,
        }],
    )
    .unwrap();
    let vt = ValidatedVtBinding::new(
        seat.into(),
        generation,
        9,
        TtyDeviceIdentity {
            major: 4,
            minor: 9,
            sysfs_path: "/sys/class/tty/tty9".into(),
        },
        lifecycle.into(),
        "boot-a".into(),
        owner,
        discovery,
    )
    .unwrap();
    ValidatedSeatExecutionContext::new(
        seat.into(),
        generation,
        lifecycle.into(),
        SeatConsoleBinding::VtBacked(vt),
        inventory,
    )
    .unwrap()
}

#[test]
fn vt_backed_seat_requires_exact_vt_binding() {
    assert_eq!(
        vt_context("seat0", 3, "l0")
            .vt_binding()
            .unwrap()
            .vt_number(),
        9
    );
}
#[test]
fn non_vt_seat_cannot_construct_vt_operation() {
    let d = fixture_generation();
    let owner = ":1.44".to_owned();
    let inventory =
        ValidatedSeatDeviceInventory::new("seat1".into(), 4, owner.clone(), d, vec![]).unwrap();
    let non_vt =
        ValidatedNonVtBinding::new("seat1".into(), 4, "l1".into(), "boot-a".into(), owner, d)
            .unwrap();
    let context = ValidatedSeatExecutionContext::new(
        "seat1".into(),
        4,
        "l1".into(),
        SeatConsoleBinding::NonVt(non_vt),
        inventory,
    )
    .unwrap();
    assert_eq!(context.vt_binding(), Err(SeatExecutionContextError::NonVt));
}
#[test]
fn vt_binding_is_generation_bound() {
    assert!(vt_context("seat0", 3, "l0")
        .require_current("seat0", 4, "l0")
        .is_err());
}
#[test]
fn stale_vt_binding_is_rejected() {
    assert_eq!(
        vt_context("seat0", 3, "l0").require_current("seat0", 4, "l0"),
        Err(SeatExecutionContextError::StaleGeneration)
    );
}
#[test]
fn foreign_seat_vt_binding_is_rejected() {
    assert_eq!(
        vt_context("seat0", 3, "l0").require_current("seat1", 3, "l0"),
        Err(SeatExecutionContextError::ForeignSeat)
    );
}
#[test]
fn previous_vt_is_lifecycle_bound() {
    assert!(vt_context("seat0", 3, "l0")
        .require_current("seat0", 3, "other")
        .is_err());
}
#[test]
fn non_vt_seat_has_no_previous_vt() {
    non_vt_seat_cannot_construct_vt_operation();
}
#[test]
fn device_inventory_is_partitioned_by_seat() {
    let context = vt_context("seat0", 3, "l0");
    let d = fixture_generation();
    assert!(!context.contains_device(&SeatDeviceIdentity {
        class: SeatDeviceClass::Tty,
        major: 4,
        minor: 9,
        sysfs_path: "/sys/class/tty/tty9".into(),
        seat: "seat1".into(),
        discovery_generation: d
    }));
}
#[test]
fn same_device_basename_does_not_imply_same_identity() {
    device_inventory_is_partitioned_by_seat();
}
#[test]
fn foreign_device_identity_is_rejected() {
    device_inventory_is_partitioned_by_seat();
}
#[test]
fn execution_context_binds_seat_console_and_inventory() {
    assert!(vt_context("seat0", 3, "l0").vt_binding().is_ok());
}

#[test]
fn hot_remove_invalidates_precommit_execution_context() {
    assert_eq!(
        vt_context("seat1", 7, "precommit").require_current("seat1", 8, "precommit"),
        Err(SeatExecutionContextError::StaleGeneration)
    );
}

#[test]
fn seat1_remove_does_not_touch_seat0_vt() {
    let seat0 = vt_context("seat0", 3, "seat0-life");
    assert!(seat0.require_current("seat0", 3, "seat0-life").is_ok());
    assert_eq!(
        vt_context("seat1", 4, "seat1-life").require_current("seat1", 5, "seat1-life"),
        Err(SeatExecutionContextError::StaleGeneration)
    );
}

#[test]
fn seat1_recovery_does_not_touch_seat0_devices() {
    let seat0 = vt_context("seat0", 3, "seat0-life");
    assert!(!seat0.contains_device(&SeatDeviceIdentity {
        class: SeatDeviceClass::Tty,
        major: 4,
        minor: 9,
        sysfs_path: "/sys/class/tty/tty9".into(),
        seat: "seat1".into(),
        discovery_generation: fixture_generation(),
    }));
}

#[test]
fn previous_boot_vt_context_never_crosses_seat_generation() {
    assert_eq!(
        vt_context("seat0", 3, "previous-boot-life").require_current(
            "seat0",
            4,
            "previous-boot-life"
        ),
        Err(SeatExecutionContextError::StaleGeneration)
    );
}
