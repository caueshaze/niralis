use super::{DiscoveryError, NiralisResponse};

pub(super) fn discovery_error_response(scope: &str, _error: DiscoveryError) -> NiralisResponse {
    NiralisResponse::Error {
        message: format!("failed to discover {scope}"),
    }
}
