#[allow(clippy::too_many_arguments)]
fn forward_pam_prompt(
    attempt: &mut WorkerAttempt,
    event_worker_id: String,
    expected_worker_pid: u32,
    transaction: crate::WorkerTransactionIdentity,
    prompt: niralis_protocol::PamPromptEnvelope,
    worker_id: &str,
    worker_pid: u32,
    seat: &str,
    generation: u64,
    attempt_id: u64,
    deadline: Instant,
    conversation: Option<&std::sync::Arc<dyn crate::PamConversationTransport>>,
    mut pam_authority: Option<&mut crate::PamConversationAuthority>,
    cancel: &crate::AttemptCancelState,
) -> Result<(), SessionError> {
    if cancel.is_cancellation_requested() {
        return Err(SessionError::LoginCancelled);
    }
    if event_worker_id != worker_id
        || expected_worker_pid != worker_pid
        || prompt.validate_shape().is_err()
        || !valid_transaction(&transaction, worker_id, seat, generation, attempt_id, "reserved")
    {
        return Err(SessionError::WorkerProtocolFailed);
    }
    let transport = conversation.ok_or(SessionError::WorkerProtocolFailed)?;
    pam_authority
        .as_mut()
        .ok_or(SessionError::WorkerProtocolFailed)?
        .accept_wire_prompt(&prompt)
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    let response = round_trip_cancellable_prompt(transport, prompt.clone(), deadline, cancel)?;
    if response.connection_id != prompt.connection_id
        || response.connection_epoch != prompt.connection_epoch
        || response.seat != prompt.seat
        || response.request_id != prompt.request_id
        || response.transaction_id != prompt.transaction_id
        || response.conversation_id != prompt.conversation_id
        || response.prompt_id != prompt.prompt_id
        || response.sequence != prompt.sequence
        || response.style != prompt.style
    {
        return Err(SessionError::WorkerProtocolFailed);
    }
    response
        .validate_shape()
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    pam_authority
        .ok_or(SessionError::WorkerProtocolFailed)?
        .accept_wire_response(&response)
        .map_err(|_| SessionError::WorkerProtocolFailed)?;
    if cancel.is_cancellation_requested() {
        return Err(SessionError::LoginCancelled);
    }
    attempt.send_supervisor_control_request(crate::WorkerControlRequest::PamPromptResponse {
        transaction: crate::ControlTransactionIdentity::from_worker(
            &transaction,
            "pam_prompt_response",
            prompt.sequence,
        ),
        worker_id: worker_id.to_owned(),
        expected_worker_pid,
        response,
    })
}

fn round_trip_cancellable_prompt(
    transport: &std::sync::Arc<dyn crate::PamConversationTransport>,
    prompt: niralis_protocol::PamPromptEnvelope,
    deadline: Instant,
    cancel: &crate::AttemptCancelState,
) -> Result<niralis_protocol::PamPromptResponseEnvelope, SessionError> {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(SessionError::WorkerTimedOut);
    };
    enum PromptWaitResult {
        Transport(Result<niralis_protocol::PamPromptResponseEnvelope, SessionError>),
        Cancelled,
    }
    let (tx, rx) = mpsc::channel::<PromptWaitResult>();
    let abort_tx = tx.clone();
    let abort_transport = Arc::clone(transport);
    let pam_hook: crate::attempt_cancel::AbortHook = Arc::new(move || {
        abort_transport.cancel();
        let _ = abort_tx.send(PromptWaitResult::Cancelled);
    });
    if cancel.set_pam_abort_hook(Some(pam_hook)).is_err() {
        return Err(SessionError::LoginCancelled);
    }
    let round_trip_transport = Arc::clone(transport);
    let handle = thread::spawn(move || {
        let _ = tx.send(PromptWaitResult::Transport(
            round_trip_transport.round_trip(prompt),
        ));
    });
    let wait_result = rx.recv_timeout(remaining);
    let clear_ok = cancel.set_pam_abort_hook(None).is_ok();
    if !matches!(&wait_result, Ok(PromptWaitResult::Transport(_))) { transport.cancel(); }
    let _ = handle.join();
    match wait_result {
        Ok(PromptWaitResult::Cancelled) => Err(SessionError::LoginCancelled),
        Ok(PromptWaitResult::Transport(res)) => {
            if !clear_ok || cancel.is_cancellation_requested() {
                Err(SessionError::LoginCancelled)
            } else {
                res
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            transport.cancel();
            if !clear_ok || cancel.is_cancellation_requested() {
                Err(SessionError::LoginCancelled)
            } else {
                Err(SessionError::WorkerTimedOut)
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(SessionError::WorkerIoFailed),
    }
}
