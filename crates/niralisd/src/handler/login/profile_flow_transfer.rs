enum Transfer {
    Done(NiralisResponse),
    /// Nothing was consumed by the launcher; the caller still owns rollback.
    Fallback(niralis_discovery::ProfileCaptureTicket),
}

fn transfer_to_launcher<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    request: ProfileRequest<'_>,
    state: &AttemptCancelState,
    session_info: niralis_protocol::SessionInfo,
    selection: niralis_discovery::PreparedSessionLaunch,
    ticket: niralis_discovery::ProfileCaptureTicket,
) -> Transfer
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    use super::super::transactions;
    let attempt_id = state.identity().attempt_id;
    let context = super::LaunchBindingContext {
        attempt_id,
        seat_generation: Some(request.generation),
        public_session_id: session_info.id.clone(),
    };
    if transactions::bind_launch_for_attempt(
        &handler.transactions,
        &request.binding,
        &context,
        &selection,
        Some(state),
    )
    .is_err()
    {
        return Transfer::Fallback(ticket);
    }
    let Ok(consumed) = transactions::consume_launch(
        &handler.transactions,
        &handler.session_directory,
        &request.binding,
        &context,
        &selection,
    ) else {
        return Transfer::Fallback(ticket);
    };
    if consumed
        .authorize_backend_handoff(&selection, attempt_id, Some(&request.binding), &context)
        .is_err()
    {
        return Transfer::Fallback(ticket);
    }
    let op = niralis_session::next_cancel_operation_id();
    if state.begin_reservation_with_executable(op).is_err() {
        return Transfer::Fallback(ticket);
    }
    match state.complete_arbiter_reservation(op) {
        Ok(niralis_session::AttemptCancelPhase::PreAdmission) => {}
        Ok(_) => return Transfer::Fallback(ticket),
        Err(_) => {
            // Operation state is unknown; retain rather than guess.
            let _ = state.fail_operation_indeterminate(op);
            handler.profile_supervisor.finish_attempt(
                &request.supervisor_binding,
                crate::profile_supervisor::FinishOutcome::Failed,
            );
            return Transfer::Done(session_unavailable());
        }
    }
    let Some(handoff) = handler
        .profile_supervisor
        .request_launch_handoff(&request.supervisor_binding, ticket)
    else {
        let _ = state.fail_without_cancel(RecoveryOutcome::Indeterminate);
        handler.profile_supervisor.finish_attempt(
            &request.supervisor_binding,
            crate::profile_supervisor::FinishOutcome::Failed,
        );
        return Transfer::Done(session_unavailable());
    };
    let attempt = crate::login_backend::LoginAttempt {
        cancel: Some(state.clone()),
        username: request.username.clone(),
        password: request.password,
        session: session_info.clone(),
        launch_mode: LaunchMode::TrustedProfile,
        launch_spec: None,
        prepared_launch: Some(selection),
        consumed_binding: Some(consumed),
        attempt_id,
        seat_generation: Some(request.generation),
        connection: Some(request.binding),
        conversation: request.conversation,
    };
    let result = handler.login_backend.login_with_profile_handoff(attempt, handoff);
    if result.is_err() {
        let _ = state.fail_without_cancel(RecoveryOutcome::Failed);
    }
    handler.profile_supervisor.finish_attempt(
        &request.supervisor_binding,
        if result.is_ok() {
            crate::profile_supervisor::FinishOutcome::Committed
        } else {
            crate::profile_supervisor::FinishOutcome::Failed
        },
    );
    Transfer::Done(super::map_backend_login_result(
        handler,
        result,
        &request.username,
        session_info,
    ))
}
