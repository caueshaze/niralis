//! Authoritative, generation-bound discovery of physical logind seats.
//!
//! D-Bus signals are deliberately not represented here.  They are hints only:
//! callers react to one by obtaining a new stable snapshot and reconciling its
//! complete contents.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

pub(in crate::launcher) static NEXT_SEAT_DISCOVERY_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::launcher) struct SeatDiscoveryGeneration(pub(in crate::launcher) u64);

impl SeatDiscoveryGeneration {
    fn next() -> Self {
        Self(
            NEXT_SEAT_DISCOVERY_GENERATION
                .fetch_add(1, Ordering::Relaxed)
                .max(1),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct ValidatedLogindSeat {
    pub(crate) owner: String,
    pub(crate) id: String,
    pub(crate) object_path: String,
    pub(crate) generation: SeatDiscoveryGeneration,
    /// The properties used for policy/classification are retained with the
    /// identity rather than inferred later from a seat name.
    pub(crate) active: bool,
    pub(crate) can_graphical: bool,
    pub(crate) can_tty: bool,
    /// logind proves the seat identity while the current udev database provides
    /// its per-device `ID_SEAT` facts. Consumers retain this generation when
    /// selecting a console or graphical/input device.
    pub(crate) devices: Vec<LogindSeatDevice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::launcher) enum LogindSeatDeviceClass {
    Drm,
    Input,
    Tty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct LogindSeatDevice {
    pub(crate) class: LogindSeatDeviceClass,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) sysfs_path: String,
    pub(crate) seat: String,
    pub(crate) generation: SeatDiscoveryGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct LogindSeatSnapshot {
    pub(crate) owner: String,
    pub(crate) generation: SeatDiscoveryGeneration,
    pub(crate) seats: Vec<ValidatedLogindSeat>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::launcher) enum SeatSnapshotError {
    Unavailable,
    OwnerChanged,
    InvalidSeat,
    DeviceChanged,
}

/// Collects `GetNameOwner -> ListSeats/properties -> GetNameOwner` on one
/// system-bus connection.  A changed owner never yields a partial snapshot.
pub(in crate::launcher) fn stable_logind_seat_snapshot(
) -> Result<LogindSeatSnapshot, SeatSnapshotError> {
    let connection = zbus::blocking::connection::Builder::system()
        .map_err(|_| SeatSnapshotError::Unavailable)?
        .method_timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| SeatSnapshotError::Unavailable)?;
    let dbus = zbus::blocking::Proxy::new(&connection, DBUS_DESTINATION, DBUS_PATH, DBUS_INTERFACE)
        .map_err(|_| SeatSnapshotError::Unavailable)?;
    let owner: String = dbus
        .call("GetNameOwner", &(LOGIND_DESTINATION,))
        .map_err(|_| SeatSnapshotError::Unavailable)?;
    if owner.is_empty() {
        return Err(SeatSnapshotError::Unavailable);
    }
    let manager = zbus::blocking::Proxy::new(
        &connection,
        LOGIND_DESTINATION,
        LOGIND_MANAGER_PATH,
        LOGIND_MANAGER_INTERFACE,
    )
    .map_err(|_| SeatSnapshotError::Unavailable)?;
    let listed: Vec<(String, zbus::zvariant::OwnedObjectPath)> = manager
        .call("ListSeats", &())
        .map_err(|_| SeatSnapshotError::Unavailable)?;
    let generation = SeatDiscoveryGeneration::next();
    let mut seats = Vec::with_capacity(listed.len());
    for (id, path) in listed {
        if id.is_empty() || path.as_str().is_empty() {
            return Err(SeatSnapshotError::InvalidSeat);
        }
        let seat = zbus::blocking::Proxy::new(
            &connection,
            LOGIND_DESTINATION,
            path.as_str(),
            "org.freedesktop.login1.Seat",
        )
        .map_err(|_| SeatSnapshotError::Unavailable)?;
        let observed_id: String = seat
            .get_property("Id")
            .map_err(|_| SeatSnapshotError::InvalidSeat)?;
        // `Active` is absent on older logind releases and is not authority for
        // console or device operations. Keep discovery compatible without
        // substituting it for the independently validated device inventory.
        let active = optional_active(seat.get_property("Active"));
        let can_graphical: bool = seat
            .get_property("CanGraphical")
            .map_err(|_| SeatSnapshotError::InvalidSeat)?;
        let can_tty: bool = seat
            .get_property("CanTTY")
            .map_err(|_| SeatSnapshotError::InvalidSeat)?;
        if observed_id != id {
            return Err(SeatSnapshotError::InvalidSeat);
        }
        // `Seat.Devices` is not part of the stable logind D-Bus interface on
        // all supported systemd versions.  The udev database is the portable
        // source used by logind for `ID_SEAT`; an absent tag means seat0.
        let devices = seat_device_inventory::collect(&id, generation)?;
        seats.push(ValidatedLogindSeat {
            owner: owner.clone(),
            id,
            object_path: path.to_string(),
            generation,
            active,
            can_graphical,
            can_tty,
            devices,
        });
    }
    let owner_after: String = dbus
        .call("GetNameOwner", &(LOGIND_DESTINATION,))
        .map_err(|_| SeatSnapshotError::Unavailable)?;
    if owner_after != owner {
        return Err(SeatSnapshotError::OwnerChanged);
    }
    for seat in &mut seats {
        let observed = seat_device_inventory::collect(&seat.id, generation)?;
        if observed != seat.devices {
            return Err(SeatSnapshotError::DeviceChanged);
        }
    }
    Ok(LogindSeatSnapshot {
        owner,
        generation,
        seats,
    })
}

fn optional_active<E>(value: Result<bool, E>) -> bool {
    value.unwrap_or(false)
}

#[cfg(any(
    test,
    feature = "integration-test-control",
    feature = "supervisor-test-fixtures"
))]
pub(in crate::launcher) fn fixture_snapshot(owner: &str, ids: &[&str]) -> LogindSeatSnapshot {
    let generation = SeatDiscoveryGeneration::next();
    LogindSeatSnapshot {
        owner: owner.to_owned(),
        generation,
        seats: ids
            .iter()
            .map(|id| ValidatedLogindSeat {
                owner: owner.to_owned(),
                id: (*id).to_owned(),
                object_path: format!("/org/freedesktop/login1/seat/{id}"),
                generation,
                active: true,
                can_graphical: true,
                can_tty: true,
                devices: Vec::new(),
            })
            .collect(),
    }
}

#[path = "seat_device_inventory.rs"]
mod seat_device_inventory;

#[cfg(test)]
pub(in crate::launcher) fn fixture_generation() -> SeatDiscoveryGeneration {
    SeatDiscoveryGeneration::next()
}

#[cfg(test)]
mod tests {
    use super::optional_active;

    #[test]
    fn missing_active_property_is_not_a_console_authority_failure() {
        assert!(!optional_active::<()>(Err(())));
        assert!(optional_active::<()>(Ok(true)));
    }
}
