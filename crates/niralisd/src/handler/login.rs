use niralis_discovery::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, SessionDirectory, UserDirectory,
};
use niralis_protocol::NiralisResponse;
use tracing::{debug, info};
use zeroize::Zeroizing;

use super::rate_limit::{is_rate_limited, record_login_failure, reset_rate_limit};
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
    let cancel = connection
        .as_ref()
        .and_then(|binding| super::transactions::attempt(&handler.transactions, binding));
    let mut pre_backend = super::login_cancellation::PreBackendGuard(cancel.clone());
    if connection.is_some()
        && cancel
            .as_ref()
            .is_none_or(|state| state.ensure_pre_admission().is_err())
    {
        return session_unavailable();
    }
    let password = Zeroizing::new(password);

    if is_rate_limited(&handler.rate_limiter, &username) {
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

    let attempt_id = cancel
        .as_ref()
        .map(|x| x.identity().attempt_id)
        .unwrap_or_else(next_login_attempt_id);
    let binding_context = LaunchBindingContext {
        attempt_id,
        seat_generation: connection
            .as_ref()
            .and_then(|binding| handler.login_backend.seat_generation(&binding.seat)),
        public_session_id: session_info.id.clone(),
    };
    if launch_mode == LaunchMode::TrustedProfile
        && (connection.is_none() || prepared_launch.is_none())
    {
        return session_unavailable();
    }
    let consumed_binding =
        if let (Some(binding), Some(prepared)) = (connection.as_ref(), prepared_launch.as_ref()) {
            if super::transactions::bind_launch_for_attempt(
                &handler.transactions,
                binding,
                &binding_context,
                prepared,
                cancel.as_ref(),
            )
            .is_err()
            {
                return session_unavailable();
            }
            #[cfg(test)]
            if let Some(hook) = handler.take_pre_consume_hook() {
                hook();
            }
            let consumed = match super::transactions::consume_launch(
                &handler.transactions,
                &handler.session_directory,
                binding,
                &binding_context,
                prepared,
            ) {
                Ok(consumed) => consumed,
                Err(_) => return session_unavailable(),
            };
            #[cfg(test)]
            if let Some(hook) = handler.take_post_consume_hook() {
                hook();
            }
            if consumed
                .authorize_backend_handoff(prepared, attempt_id, Some(binding), &binding_context)
                .is_err()
            {
                return session_unavailable();
            }
            Some(consumed)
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

    if cancel
        .as_ref()
        .is_some_and(|state| state.ensure_pre_admission().is_err())
    {
        return session_unavailable();
    }
    pre_backend.0 = None;
    match handler.login_backend.login(LoginAttempt {
        cancel,
        username: username.clone(),
        password,
        session: session_info.clone(),
        launch_mode,
        launch_spec,
        prepared_launch,
        consumed_binding,
        attempt_id,
        seat_generation: binding_context.seat_generation,
        connection,
        conversation,
    }) {
        Ok(_started) => {
            reset_rate_limit(&handler.rate_limiter, &username);
            NiralisResponse::LoginOk {
                session: session_info,
            }
        }
        Err(LoginBackendError::Cancelled) => NiralisResponse::Error {
            message: "login cancellation accepted".to_owned(),
        },
        Err(LoginBackendError::AuthenticationFailed) => {
            record_login_failure(&handler.rate_limiter, &username);
            login_failed()
        }
        Err(LoginBackendError::AuthenticatedSessionFailed) => {
            reset_rate_limit(&handler.rate_limiter, &username);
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
