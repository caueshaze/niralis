use std::time::Instant;

use niralis_discovery::{SessionDirectory, UserDirectory};
use niralis_protocol::NiralisResponse;
use tracing::{debug, info};
use zeroize::Zeroizing;

use super::DaemonHandler;
use crate::login_backend::{next_login_attempt_id, LoginAttempt, LoginBackend, LoginBackendError};

pub(super) fn handle_login_with_binding<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    username: String,
    password: String,
    session: String,
    connection: Option<niralis_session::LoginRequestBinding>,
    conversation: Option<std::sync::Arc<dyn niralis_session::PamConversationTransport>>,
) -> NiralisResponse
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    let password = Zeroizing::new(password);

    if is_rate_limited(handler, &username) {
        info!(username = %username, "login rejected by rate limit");
        return login_failed();
    }

    let Some(launch_spec) = (match handler.session_directory.resolve_launch_spec(&session) {
        Ok(session) => session,
        Err(error) => {
            debug!(session_id = %session, error = %error, resolution_stage = "launch_spec", "session launch specification unavailable");
            return session_unavailable();
        }
    }) else {
        info!(username = %username, "requested session is unavailable");
        return session_unavailable();
    };
    let prepared_launch = match handler.session_directory.prepare_launch(&session) {
        Ok(plan) => plan,
        Err(error) => {
            debug!(session_id = %session, error = %error, resolution_stage = "prepared_launch", "session launch preparation unavailable");
            return session_unavailable();
        }
    };
    // Profile launches remain unavailable until identity can be bound through exec.
    if prepared_launch
        .as_ref()
        .is_some_and(|plan| plan.profile().is_some())
    {
        return session_unavailable();
    }
    if let (Some(binding), Some(prepared_launch)) = (connection.as_ref(), prepared_launch.as_ref())
    {
        if !super::transactions::bind_launch(&handler.transactions, binding, prepared_launch) {
            return session_unavailable();
        }
    }
    let session = launch_spec.session.clone();

    match handler.login_backend.login(LoginAttempt {
        username: username.clone(),
        password,
        session: session.clone(),
        launch_spec,
        prepared_launch,
        attempt_id: next_login_attempt_id(),
        connection,
        conversation,
    }) {
        Ok(_started) => {
            reset_rate_limit(handler, &username);
            NiralisResponse::LoginOk { session }
        }
        Err(LoginBackendError::AuthenticationFailed) => {
            record_login_failure(handler, &username);
            login_failed()
        }
        Err(LoginBackendError::AuthenticatedSessionFailed) => {
            reset_rate_limit(handler, &username);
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

pub(super) fn login_failed() -> NiralisResponse {
    NiralisResponse::LoginFailed {
        message: "login failed".to_owned(),
    }
}

pub(super) fn session_unavailable() -> NiralisResponse {
    NiralisResponse::SessionUnavailable {
        message: "session unavailable".to_owned(),
    }
}

fn is_rate_limited<L, U, D>(handler: &DaemonHandler<L, U, D>, username: &str) -> bool {
    match handler.rate_limiter.lock() {
        Ok(mut limiter) => limiter.is_limited(username, Instant::now()),
        Err(_) => {
            debug!("login rate limiter mutex is poisoned");
            true
        }
    }
}

fn record_login_failure<L, U, D>(handler: &DaemonHandler<L, U, D>, username: &str) {
    match handler.rate_limiter.lock() {
        Ok(mut limiter) => limiter.record_failure(username, Instant::now()),
        Err(_) => debug!("login rate limiter mutex is poisoned"),
    }
}

fn reset_rate_limit<L, U, D>(handler: &DaemonHandler<L, U, D>, username: &str) {
    match handler.rate_limiter.lock() {
        Ok(mut limiter) => limiter.reset(username),
        Err(_) => debug!("login rate limiter mutex is poisoned"),
    }
}
