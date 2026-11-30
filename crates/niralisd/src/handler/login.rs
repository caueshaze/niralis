use std::time::Instant;

use niralis_discovery::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, SessionDirectory, UserDirectory,
};
use niralis_protocol::NiralisResponse;
use tracing::{debug, info};
use zeroize::Zeroizing;

use super::{DaemonHandler, LaunchBindingContext};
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
    handle_login_with_mode_and_binding(
        handler,
        username,
        password,
        session,
        LaunchModeSelector::Traditional,
        connection,
        conversation,
    )
}

pub(super) fn handle_login_with_mode_and_binding<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    username: String,
    password: String,
    session: String,
    mode: LaunchModeSelector,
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

    let Some(resolved) = (match handler
        .session_directory
        .resolve_session_launch(&session, &mode)
    {
        Ok(resolved) => resolved,
        Err(error) => {
            debug!(
                session_id = %session,
                error = %error,
                resolution_stage = "resolve_session_launch",
                "session launch resolution unavailable"
            );
            return session_unavailable();
        }
    }) else {
        info!(username = %username, "requested session is unavailable");
        return session_unavailable();
    };
    if resolved.mode != mode.mode() {
        return session_unavailable();
    }

    let (session_info, launch_spec, prepared_launch, launch_mode) = match resolved.payload {
        PreparedLaunchPayload::Traditional {
            launch_spec,
            prepared_launch,
        } => {
            if prepared_launch.as_ref().is_some_and(|plan| {
                plan.launch_mode() != LaunchMode::Traditional || plan.profile().is_some()
            }) {
                return session_unavailable();
            }
            (
                launch_spec.session.clone(),
                Some(launch_spec),
                prepared_launch,
                LaunchMode::Traditional,
            )
        }
        PreparedLaunchPayload::TrustedProfile {
            session: session_info,
            prepared_launch,
        } => {
            if prepared_launch.launch_mode() != LaunchMode::TrustedProfile
                || prepared_launch.profile().is_none()
            {
                return session_unavailable();
            }
            (
                session_info,
                None,
                Some(prepared_launch),
                LaunchMode::TrustedProfile,
            )
        }
    };

    let attempt_id = next_login_attempt_id();
    let binding_context = LaunchBindingContext {
        attempt_id,
        seat_generation: connection
            .as_ref()
            .and_then(|binding| handler.login_backend.seat_generation(&binding.seat)),
        lifecycle_id: None,
        public_session_id: session_info.id.clone(),
    };
    if launch_mode == LaunchMode::TrustedProfile
        && (connection.is_none() || prepared_launch.is_none())
    {
        return session_unavailable();
    }
    let consumed_binding =
        if let (Some(binding), Some(prepared)) = (connection.as_ref(), prepared_launch.as_ref()) {
            if super::transactions::bind_launch(
                &handler.transactions,
                binding,
                &binding_context,
                prepared,
            )
            .is_err()
            {
                return session_unavailable();
            }
            #[cfg(test)]
            if let Some(hook) = handler.take_pre_consume_hook() {
                hook();
            }
            match super::transactions::consume_launch(
                &handler.transactions,
                &handler.session_directory,
                binding,
                &binding_context,
                prepared,
            ) {
                Ok(consumed) => Some(consumed),
                Err(_) => return session_unavailable(),
            }
        } else {
            None
        };
    // Profile launches remain unavailable until I1.C binds content immutability through exec.
    if launch_mode == LaunchMode::TrustedProfile
        || consumed_binding
            .as_ref()
            .is_some_and(|bound| bound.mode() == LaunchMode::TrustedProfile)
        || prepared_launch.as_ref().is_some_and(|plan| {
            plan.launch_mode() == LaunchMode::TrustedProfile || plan.profile().is_some()
        })
    {
        return session_unavailable();
    }

    match handler.login_backend.login(LoginAttempt {
        username: username.clone(),
        password,
        session: session_info.clone(),
        launch_mode,
        launch_spec,
        prepared_launch,
        consumed_binding,
        attempt_id,
        connection,
        conversation,
    }) {
        Ok(_started) => {
            reset_rate_limit(handler, &username);
            NiralisResponse::LoginOk {
                session: session_info,
            }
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
