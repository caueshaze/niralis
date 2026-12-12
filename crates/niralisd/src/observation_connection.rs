use crate::connection::ValidatedPeerIdentity;
use niralis_protocol::{GreeterConnectionId, SeatId};
use niralis_session::SeatObservationIdentity;

pub(crate) struct ObservationConnection {
    pub(crate) id: GreeterConnectionId,
    pub(crate) epoch: u64,
    pub(crate) seat: SeatId,
    pub(crate) peer: ValidatedPeerIdentity,
    pub(crate) identity: Option<SeatObservationIdentity>,
}
impl ObservationConnection {
    pub(crate) fn matches(
        &self,
        request: &niralis_protocol::ObservationRequestEnvelope,
        peer: ValidatedPeerIdentity,
    ) -> bool {
        request.connection_id == self.id
            && request.connection_epoch == self.epoch
            && request.seat == self.seat
            && peer == self.peer
    }
}
