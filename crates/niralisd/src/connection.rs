use niralis_protocol::{GreeterConnectionId, SeatId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedPeerIdentity {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) pid: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GreeterConnectionAuthority {
    connection_id: GreeterConnectionId,
    connection_epoch: u64,
    seat: SeatId,
    seat_generation: u64,
    peer_identity: ValidatedPeerIdentity,
}

impl GreeterConnectionAuthority {
    pub(crate) fn issue(
        connection_id: GreeterConnectionId,
        connection_epoch: u64,
        seat: SeatId,
        seat_generation: u64,
        peer_identity: ValidatedPeerIdentity,
    ) -> Self {
        Self {
            connection_id,
            connection_epoch,
            seat,
            seat_generation,
            peer_identity,
        }
    }

    pub(crate) fn connection_id(&self) -> &GreeterConnectionId {
        &self.connection_id
    }
    pub(crate) fn connection_epoch(&self) -> u64 {
        self.connection_epoch
    }
    pub(crate) fn seat(&self) -> &SeatId {
        &self.seat
    }
    pub(crate) fn seat_generation(&self) -> u64 {
        self.seat_generation
    }
    pub(crate) fn matches(&self, id: &GreeterConnectionId, epoch: u64, seat: &SeatId) -> bool {
        &self.connection_id == id && self.connection_epoch == epoch && &self.seat == seat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeter_connection_cannot_cross_seat() {
        let authority = GreeterConnectionAuthority::issue(
            GreeterConnectionId::new_for_wire("connection".into()),
            7,
            SeatId::new_for_wire("seat0".into()),
            1,
            ValidatedPeerIdentity {
                uid: 1000,
                gid: 1000,
                pid: None,
            },
        );
        assert!(!authority.matches(
            &GreeterConnectionId::new_for_wire("connection".into()),
            7,
            &SeatId::new_for_wire("seat1".into()),
        ));
    }

    #[test]
    fn seat_generation_is_bound_to_greeter_authority() {
        let authority = GreeterConnectionAuthority::issue(
            GreeterConnectionId::new_for_wire("connection".into()),
            7,
            SeatId::new_for_wire("seat0".into()),
            12,
            ValidatedPeerIdentity {
                uid: 1000,
                gid: 1000,
                pid: None,
            },
        );
        assert_eq!(authority.seat_generation(), 12);
    }
}
