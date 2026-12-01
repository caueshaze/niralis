type PamReply = niralis_protocol::PamPromptResponseEnvelope;
type PamPrompt = niralis_protocol::PamPromptEnvelope;

struct PendingPam {
    prompt: PamPrompt,
    reply: std::sync::mpsc::SyncSender<PamReply>,
}

#[derive(Default)]
struct PamInbox {
    pending: Option<PendingPam>,
    cancelled: bool,
    request_id: Option<u64>,
}

struct SocketPamConversation {
    writer: Arc<Mutex<UnixStream>>,
    connection_id: niralis_protocol::GreeterConnectionId,
    connection_epoch: u64,
    seat: niralis_protocol::SeatId,
    inbox: Mutex<PamInbox>,
}

impl SocketPamConversation {
    fn new(
        writer: Arc<Mutex<UnixStream>>,
        connection_id: niralis_protocol::GreeterConnectionId,
        connection_epoch: u64,
        seat: niralis_protocol::SeatId,
    ) -> Self {
        Self {
            writer,
            connection_id,
            connection_epoch,
            seat,
            inbox: Mutex::new(PamInbox::default()),
        }
    }

    fn reset(&self, request_id: u64) -> Result<()> {
        let mut inbox = self
            .inbox
            .lock()
            .map_err(|_| NiralisdError::ProtocolRejected("PAM inbox poisoned"))?;
        if inbox.pending.is_some() {
            return Err(NiralisdError::ProtocolRejected("PAM prompt still pending"));
        }
        inbox.cancelled = false;
        inbox.request_id = Some(request_id);
        Ok(())
    }

    fn deliver(&self, response: PamReply) -> Result<()> {
        response
            .validate_shape()
            .map_err(|_| NiralisdError::ProtocolRejected("invalid PAM response"))?;
        let mut inbox = self
            .inbox
            .lock()
            .map_err(|_| NiralisdError::ProtocolRejected("PAM inbox poisoned"))?;
        let pending = inbox
            .pending
            .as_ref()
            .ok_or(NiralisdError::ProtocolRejected("unsolicited PAM response"))?;
        let p = &pending.prompt;
        if response.connection_id != p.connection_id
            || response.connection_epoch != p.connection_epoch
            || response.seat != p.seat
            || response.request_id != p.request_id
            || response.transaction_id != p.transaction_id
            || response.conversation_id != p.conversation_id
            || response.prompt_id != p.prompt_id
            || response.sequence != p.sequence
            || response.style != p.style
        {
            return Err(NiralisdError::ProtocolRejected("divergent PAM response"));
        }
        let pending = inbox.pending.take().unwrap();
        pending
            .reply
            .try_send(response)
            .map_err(|_| NiralisdError::ProtocolRejected("PAM reply unavailable"))
    }
}

impl niralis_session::PamConversationTransport for SocketPamConversation {
    fn round_trip(
        &self,
        prompt: PamPrompt,
    ) -> std::result::Result<PamReply, niralis_session::SessionError> {
        use niralis_session::SessionError;
        prompt
            .validate_shape()
            .map_err(|_| SessionError::WorkerProtocolFailed)?;
        if prompt.connection_id != self.connection_id
            || prompt.connection_epoch != self.connection_epoch
            || prompt.seat != self.seat
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| SessionError::WorkerIoFailed)?;
        {
            let mut inbox = self
                .inbox
                .lock()
                .map_err(|_| SessionError::WorkerIoFailed)?;
            if inbox.cancelled {
                return Err(SessionError::LoginCancelled);
            }
            if inbox.request_id != Some(prompt.request_id.0) {
                return Err(SessionError::WorkerProtocolFailed);
            }
            if inbox.pending.is_some() {
                return Err(SessionError::WorkerProtocolFailed);
            }
            inbox.pending = Some(PendingPam {
                prompt: prompt.clone(),
                reply: tx,
            });
        }
        if write_json_line(&mut writer, &prompt).is_err() {
            self.cancel();
            return Err(SessionError::WorkerIoFailed);
        }
        drop(writer);
        rx.recv().map_err(|_| SessionError::LoginCancelled)
    }

    fn cancel(&self) {
        if let Ok(mut inbox) = self.inbox.lock() {
            // Sticky cancellation closes the race with prompt registration.
            inbox.cancelled = true;
            inbox.pending.take();
        }
    }
}
