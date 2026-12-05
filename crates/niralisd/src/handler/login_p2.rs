include!("login_entry_layout.rs");
// Existing transaction logic is retained for traditional requests and direct
// contract tests. This function cannot grant supervisor authority or open the
// later profile execution gate. Profile entry currently stops in the wrapper.
fn handle_login_after_supervisor_preflight<L, U, D>(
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
    // Bind a recaptured verity capability to the same transaction's cancellation
    // state. The profile execution gate below remains closed until transfer and
    // exec are implemented and validated.
    if launch_mode == LaunchMode::TrustedProfile {
        let (Some(prepared), Some(binding), Some(state), Some(consumed)) = (
            prepared_launch.as_ref(),
            connection.as_ref(),
            cancel.as_ref(),
            consumed_binding.as_ref(),
        ) else {
            return session_unavailable();
        };
        if consumed.mode() != LaunchMode::TrustedProfile
            || state.identity().attempt_id != attempt_id
            || state.identity().request_id != binding.request_id
        {
            return session_unavailable();
        }
        if !handler.profile_supervisor.still_alive() { return session_unavailable(); }
        let operation = niralis_session::next_cancel_operation_id();
        if state.begin_operation(operation).is_err() {
            return session_unavailable();
        }
        match prepared.capture_verified_executable() {
            Ok(capability) => {
                if !handler.profile_supervisor.still_alive() {
                    drop(capability);
                    let _ = state.fail_operation_indeterminate(operation);
                    return session_unavailable();
                }
                if state
                    .complete_prepared_executable_capture(operation, capability)
                    .is_err()
                {
                    let _ = state.fail_operation_indeterminate(operation);
                    return session_unavailable();
                }
            }
            Err(niralis_discovery::verified_executable::VerifiedCaptureError::Rejected) => {
                let _ = state.complete_operation(operation, false);
                return session_unavailable();
            }
            Err(niralis_discovery::verified_executable::VerifiedCaptureError::Indeterminate) => {
                let _ = state.fail_operation_indeterminate(operation);
                return session_unavailable();
            }
        }
        // The handler's current profile branch is deliberately not connected
        // to launcher→probe execution. Dispose the locally captured capability
        // before returning so this closed path cannot leave an executable FD
        // retained in the transaction state. Any failure is still indeterminate.
        let identity = state.identity();
        if state
            .dispose_unsent_executable_for_rollback(identity)
            .is_err()
        {
            let _ = state.fail_without_cancel(niralis_session::RecoveryOutcome::Indeterminate);
            return session_unavailable();
        }
        let _ = state.fail_without_cancel(niralis_session::RecoveryOutcome::Failed);
        return session_unavailable();
    }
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
    let result = handler.login_backend.login(LoginAttempt {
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
    });
    map_backend_login_result(handler, result, &username, session_info)
}

include!("login_result_layout.rs");
