use niralis_protocol::{NiralisRequest, NiralisResponse};
use std::sync::Arc;

pub trait RequestHandler: Send + Sync {
    fn observe_seat(&self, _seat: &niralis_protocol::SeatId) -> niralis_session::SeatObservation {
        niralis_session::SeatObservation::backend_unavailable()
    }
    fn handle_observation(
        &self,
        _request: niralis_protocol::ObservationRequest,
    ) -> niralis_protocol::ObservationResult {
        niralis_protocol::ObservationResult::Unavailable
    }

    fn handle(&self, request: NiralisRequest) -> NiralisResponse;
    fn seat_generation(&self, _seat: &niralis_protocol::SeatId) -> Option<u64> {
        Some(0)
    }
    fn greeter_connection_is_current(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
    ) -> bool {
        self.seat_generation(authority.seat()) == Some(authority.seat_generation())
    }
    fn handle_authenticated(
        &self,
        _authority: &crate::connection::GreeterConnectionAuthority,
        _request_id: u64,
        request: NiralisRequest,
    ) -> NiralisResponse {
        self.handle(request)
    }
    fn handle_authenticated_with_transport(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
        _conversation: Arc<dyn niralis_session::PamConversationTransport>,
    ) -> NiralisResponse {
        self.handle_authenticated(authority, request_id, request)
    }
    fn prepare_login(
        &self,
        _authority: &crate::connection::GreeterConnectionAuthority,
        _request_id: u64,
    ) -> Result<Option<niralis_session::AttemptCancelState>, NiralisResponse> {
        Ok(None)
    }
    fn handle_prepared_login(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
        conversation: Arc<dyn niralis_session::PamConversationTransport>,
        _cancel: Option<niralis_session::AttemptCancelState>,
    ) -> NiralisResponse {
        self.handle_authenticated_with_transport(authority, request_id, request, conversation)
    }
    fn connection_closed(&self, _authority: &crate::connection::GreeterConnectionAuthority) {}
    fn cancel_authenticated(
        &self,
        _authority: &crate::connection::GreeterConnectionAuthority,
        _request_id: u64,
        _target_request_id: u64,
    ) -> NiralisResponse {
        NiralisResponse::Error {
            message: "request is not cancellable".to_owned(),
        }
    }
}
pub trait RecoveryAdminHandler: Send + Sync {
    fn handle_recovery_admin(
        &self,
        request: niralis_session::RecoveryAdminRequest,
    ) -> std::result::Result<niralis_session::RecoveryAdminResponse, String>;
}
