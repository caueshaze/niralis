fn map_backend_login_result<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    result: std::result::Result<niralis_session::StartedSession, LoginBackendError>,
    username: &str,
    session_info: niralis_protocol::SessionInfo,
) -> NiralisResponse
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    match result {
        Ok(_started) => {
            reset_rate_limit(&handler.rate_limiter, username);
            NiralisResponse::LoginOk {
                session: session_info,
            }
        }
        Err(LoginBackendError::Cancelled) => NiralisResponse::Error {
            message: "login cancellation accepted".to_owned(),
        },
        Err(LoginBackendError::AuthenticationFailed) => {
            record_login_failure(&handler.rate_limiter, username);
            login_failed()
        }
        Err(LoginBackendError::AuthenticatedSessionFailed) => {
            reset_rate_limit(&handler.rate_limiter, username);
            NiralisResponse::Error {
                message: "failed to start session".to_owned(),
            }
        }
        Err(LoginBackendError::InfrastructureFailed) => NiralisResponse::Error {
            message: "failed to start session".to_owned(),
        },
        Err(LoginBackendError::SeatUnavailable) => NiralisResponse::Error {
            message: "session seat is busy recovering or quarantined".to_owned(),
        },
        Err(LoginBackendError::WorkerDiedAndWasRecovered) => NiralisResponse::Error {
            message: "session worker died and the session was recovered".to_owned(),
        },
        Err(LoginBackendError::WorkerRecoveryIncomplete) => NiralisResponse::Error {
            message: "session worker died and recovery is incomplete".to_owned(),
        },
    }
}

include!("login_responses.rs");
