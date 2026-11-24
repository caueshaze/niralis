//! Seat-scoped immutable console/device capabilities; scalars cannot authorize I/O.

use super::seat_discovery::{LogindSeatDeviceClass, SeatDiscoveryGeneration, ValidatedLogindSeat};
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct TtyDeviceIdentity {
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) sysfs_path: String,
}

/// Serializable facts projected from, but unable to authorize, a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct DurableVtBindingFacts {
    pub(crate) boot_id: String,
    pub(crate) seat: String,
    pub(crate) lifecycle_id: String,
    pub(crate) logind_owner: String,
    pub(crate) vt_number: u32,
    pub(crate) tty: TtyDeviceIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct ValidatedVtBinding {
    seat: String,
    seat_generation: u64,
    vt_number: u32,
    tty: TtyDeviceIdentity,
    lifecycle_id: String,
    boot_id: String,
    logind_owner: String,
    discovery_generation: SeatDiscoveryGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct ValidatedNonVtBinding {
    seat: String,
    seat_generation: u64,
    lifecycle_id: String,
    boot_id: String,
    logind_owner: String,
    discovery_generation: SeatDiscoveryGeneration,
}

/// A non-VT seat has no type that exposes a VT number or VT operation.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) enum SeatConsoleBinding {
    VtBacked(ValidatedVtBinding),
    NonVt(ValidatedNonVtBinding),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::launcher) enum SeatDeviceClass {
    Drm,
    Input,
    Tty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct SeatDeviceIdentity {
    pub(crate) class: SeatDeviceClass,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) sysfs_path: String,
    pub(crate) seat: String,
    pub(crate) discovery_generation: SeatDiscoveryGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct ValidatedSeatDeviceInventory {
    seat: String,
    seat_generation: u64,
    logind_owner: String,
    discovery_generation: SeatDiscoveryGeneration,
    devices: Vec<SeatDeviceIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) struct ValidatedSeatExecutionContext {
    seat: String,
    seat_generation: u64,
    lifecycle_id: String,
    logind_owner: String,
    console: SeatConsoleBinding,
    inventory: ValidatedSeatDeviceInventory,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::launcher) enum SeatExecutionContextError {
    InvalidIdentity,
    ForeignSeat,
    StaleGeneration,
    NonVt,
}

#[allow(dead_code)]
impl ValidatedVtBinding {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::launcher) fn new(
        seat: String,
        seat_generation: u64,
        vt_number: u32,
        tty: TtyDeviceIdentity,
        lifecycle_id: String,
        boot_id: String,
        logind_owner: String,
        discovery_generation: SeatDiscoveryGeneration,
    ) -> Result<Self, SeatExecutionContextError> {
        if seat.is_empty()
            || seat_generation == 0
            || !(1..=63).contains(&vt_number)
            || tty.major != 4
            || tty.minor != vt_number
            || tty.sysfs_path.is_empty()
            || lifecycle_id.is_empty()
            || boot_id.is_empty()
            || logind_owner.is_empty()
        {
            return Err(SeatExecutionContextError::InvalidIdentity);
        }
        Ok(Self {
            seat,
            seat_generation,
            vt_number,
            tty,
            lifecycle_id,
            boot_id,
            logind_owner,
            discovery_generation,
        })
    }

    pub(in crate::launcher) fn vt_number(&self) -> u32 {
        self.vt_number
    }
    pub(in crate::launcher) fn durable_facts(&self) -> DurableVtBindingFacts {
        DurableVtBindingFacts {
            boot_id: self.boot_id.clone(),
            seat: self.seat.clone(),
            lifecycle_id: self.lifecycle_id.clone(),
            logind_owner: self.logind_owner.clone(),
            vt_number: self.vt_number,
            tty: self.tty.clone(),
        }
    }
    pub(in crate::launcher) fn matches(
        &self,
        seat: &str,
        generation: u64,
        lifecycle: &str,
    ) -> bool {
        self.seat == seat && self.seat_generation == generation && self.lifecycle_id == lifecycle
    }
}

#[allow(dead_code)]
impl ValidatedNonVtBinding {
    pub(in crate::launcher) fn new(
        seat: String,
        seat_generation: u64,
        lifecycle_id: String,
        boot_id: String,
        logind_owner: String,
        discovery_generation: SeatDiscoveryGeneration,
    ) -> Result<Self, SeatExecutionContextError> {
        if seat.is_empty()
            || seat_generation == 0
            || lifecycle_id.is_empty()
            || boot_id.is_empty()
            || logind_owner.is_empty()
        {
            return Err(SeatExecutionContextError::InvalidIdentity);
        }
        Ok(Self {
            seat,
            seat_generation,
            lifecycle_id,
            boot_id,
            logind_owner,
            discovery_generation,
        })
    }
}

#[allow(dead_code)]
impl ValidatedSeatDeviceInventory {
    pub(in crate::launcher) fn from_logind_snapshot(
        seat: &ValidatedLogindSeat,
        seat_generation: u64,
    ) -> Result<Self, SeatExecutionContextError> {
        let devices = seat
            .devices
            .iter()
            .map(|device| SeatDeviceIdentity {
                class: match device.class {
                    LogindSeatDeviceClass::Drm => SeatDeviceClass::Drm,
                    LogindSeatDeviceClass::Input => SeatDeviceClass::Input,
                    LogindSeatDeviceClass::Tty => SeatDeviceClass::Tty,
                },
                major: device.major,
                minor: device.minor,
                sysfs_path: device.sysfs_path.clone(),
                seat: device.seat.clone(),
                discovery_generation: device.generation,
            })
            .collect();
        Self::new(
            seat.id.clone(),
            seat_generation,
            seat.owner.clone(),
            seat.generation,
            devices,
        )
    }

    pub(in crate::launcher) fn new(
        seat: String,
        seat_generation: u64,
        logind_owner: String,
        discovery_generation: SeatDiscoveryGeneration,
        devices: Vec<SeatDeviceIdentity>,
    ) -> Result<Self, SeatExecutionContextError> {
        if seat.is_empty()
            || seat_generation == 0
            || logind_owner.is_empty()
            || devices.iter().any(|device| {
                device.seat != seat
                    || device.sysfs_path.is_empty()
                    || device.discovery_generation != discovery_generation
            })
        {
            return Err(SeatExecutionContextError::InvalidIdentity);
        }
        Ok(Self {
            seat,
            seat_generation,
            logind_owner,
            discovery_generation,
            devices,
        })
    }

    pub(in crate::launcher) fn contains(&self, device: &SeatDeviceIdentity) -> bool {
        self.devices.contains(device)
    }
}

#[path = "seat_execution_context.rs"]
mod seat_execution_context;
