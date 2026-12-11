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
    // Dispatch is gated by the explicit operator opt-in, not by live
    // coordinator liveness: if a profile is configured+registered but the
    // supervisor cannot bind, TrustedProfile selection fails closed below
    // instead of silently downgrading to Traditional desktop-entry exec.
    // trusted_profile_id only reads in-memory catalog state; profile file
    // resolution still happens post-authentication in the profile flow.
    let mode = if handler
        .config
        .profile_supervisor
        .as_ref()
        .is_some_and(|s| s.enabled)
    {
        match handler.session_directory.trusted_profile_id(&session) {
            Ok(Some(profile_id)) => LaunchModeSelector::TrustedProfile { profile_id },
            Ok(None) => LaunchModeSelector::Traditional,
            Err(error) => {
                debug!(
                    session_id = %session,
                    error = %error,
                    "trusted profile dispatch unavailable"
                );
                return session_unavailable();
            }
        }
    } else {
        LaunchModeSelector::Traditional
    };
    handle_login_with_mode_and_binding(
        handler,
        username,
        password,
        session,
        mode,
        connection,
        conversation,
    )
}

/// Until a prestarted, authenticated supervisor and global FD exclusion are
/// proven, no profile resolution may run: resolution itself opens executable
/// descriptors. Traditional requests use the existing path unchanged.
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
    L: LoginBackend, U: UserDirectory, D: SessionDirectory,
{
    if mode.mode() == LaunchMode::TrustedProfile {
        let cancel = connection.as_ref().and_then(|b| super::transactions::attempt(&handler.transactions, b));
        let Some(binding) = connection.as_ref() else { return session_unavailable(); };
        let Some(state) = cancel.as_ref() else { return session_unavailable(); };
        let Some(generation) = handler.login_backend.seat_generation(&binding.seat).filter(|g| *g != 0) else {
            let _pre_backend = super::login_cancellation::PreBackendGuard(cancel);
            return session_unavailable();
        };
        let supervisor_binding = niralis_session::profile_supervisor_candidate::AttemptBinding {
            seat: binding.seat.clone(),
            lifecycle: niralis_session::profile_supervisor_candidate::authority_lifecycle(
                &binding.connection_id, binding.connection_epoch, binding.request_id, state.identity().attempt_id,
            ),
            attempt: state.identity().attempt_id,
            generation,
        };
        if !handler.profile_supervisor.bind_once(supervisor_binding.clone()) {
            let _pre_backend = super::login_cancellation::PreBackendGuard(cancel);
            return session_unavailable();
        }
        if !handler.profile_supervisor.still_alive() {
            // Ours just bound but the child died before the peek: close this
            // attempt fail-closed instead of leaking a Busy zombie.
            handler.profile_supervisor.finish_attempt(
                &supervisor_binding,
                crate::profile_supervisor::FinishOutcome::Failed,
            );
            let _pre_backend = super::login_cancellation::PreBackendGuard(cancel);
            return session_unavailable();
        }
        if handler.profile_supervisor.arbiter_enabled() {
            return profile_flow::run_arbiter_profile(
                handler,
                profile_flow::ProfileRequest {
                    username,
                    password: zeroize::Zeroizing::new(password),
                    session: &session,
                    mode: &mode,
                    binding: binding.clone(),
                    generation,
                    supervisor_binding,
                    conversation,
                },
                state,
            );
        }
        // Bound but not arbiter-run (fixture configurations only): the inner
        // closed path may still inspect liveness, but this attempt never
        // reaches a supervisor terminal exchange, so it closes fail-closed.
        let response = handle_login_after_supervisor_preflight(
            handler,
            username,
            password,
            session,
            mode,
            connection,
            conversation,
        );
        handler.profile_supervisor.finish_attempt(
            &supervisor_binding,
            crate::profile_supervisor::FinishOutcome::Failed,
        );
        return response;
    }
    handle_login_after_supervisor_preflight(handler, username, password, session, mode, connection, conversation)
}

// Tests for pre-existing post-preflight binding/cancellation contracts invoke
// the inner path directly; this is not a production supervisor witness.
#[cfg(test)]
pub(super) fn handle_login_after_supervisor_preflight_for_test<L, U, D>(
    handler: &DaemonHandler<L, U, D>, username: String, password: String, session: String,
    mode: LaunchModeSelector, connection: Option<niralis_session::LoginRequestBinding>,
    conversation: Option<std::sync::Arc<dyn niralis_session::PamConversationTransport>>,
) -> NiralisResponse
where L: LoginBackend, U: UserDirectory, D: SessionDirectory,
{
    handle_login_after_supervisor_preflight(handler, username, password, session, mode, connection, conversation)
}
