//! Read-only registry facts. These types cannot be converted into admission leases.
use niralis_protocol::SeatAvailability;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatObservationIdentity {
    pub(crate) seat: String,
    pub(crate) owner: String,
    pub(crate) object_path: String,
    pub(crate) seat_epoch: u64,
    pub(crate) properties: (bool, bool, bool),
    pub(crate) devices: Vec<(u8, u32, u32, String, String)>,
}
#[derive(Debug, Clone)]
pub struct SeatObservation {
    pub(crate) identity: Option<SeatObservationIdentity>,
    pub(crate) availability: SeatAvailability,
}
impl SeatObservation {
    pub fn backend_unavailable() -> Self {
        Self {
            identity: None,
            availability: SeatAvailability::UnknownBackendUnavailable,
        }
    }
    pub fn identity(&self) -> Option<&SeatObservationIdentity> {
        self.identity.as_ref()
    }
    pub fn availability(&self) -> SeatAvailability {
        self.availability
    }
}

// No production constructor exists. Protocol tests can supply closed snapshots
// only in explicitly armed builds, excluded by the existing release guard.
#[cfg(feature = "supervisor-test-fixtures")]
impl SeatObservation {
    pub fn fixture(seat: &str, epoch: u64, availability: SeatAvailability) -> Self {
        let identity = matches!(
            availability,
            SeatAvailability::Available
                | SeatAvailability::Occupied
                | SeatAvailability::RecoveryBlocked
        )
        .then(|| SeatObservationIdentity {
            seat: seat.into(),
            owner: ":fixture".into(),
            object_path: "/fixture".into(),
            seat_epoch: epoch,
            properties: (true, true, true),
            devices: Vec::new(),
        });
        Self {
            identity,
            availability,
        }
    }
}
