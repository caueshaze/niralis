    use super::*;
    use crate::config::Config;
    use crate::handler::DaemonHandler;
    use crate::login_backend::{LoginAttempt, LoginBackend, LoginBackendError};
    use niralis_discovery::{
        DiscoveryError, ResolvedSessionLaunchSpec, SessionDirectory, UserDirectory,
    };
    use niralis_protocol::*;
    use niralis_session::{
        AttemptCancelPhase, AttemptCancelState, RecoveryOutcome, StartedSession,
    };
    use std::sync::mpsc;
    use std::time::Duration;

    pub(super) struct ClientShutdown(pub(super) UnixStream);
    impl Drop for ClientShutdown {
        fn drop(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }
    pub(super) struct Directories;
    fn session() -> SessionInfo {
        SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        }
    }
    impl UserDirectory for Directories {
        fn list_users(&self) -> std::result::Result<Vec<UserInfo>, DiscoveryError> {
            Ok(vec![])
        }
    }
    impl SessionDirectory for Directories {
        fn list_sessions(&self) -> std::result::Result<Vec<SessionInfo>, DiscoveryError> {
            Ok(vec![session()])
        }
        fn find_session(
            &self,
            _: &str,
        ) -> std::result::Result<Option<SessionInfo>, DiscoveryError> {
            Ok(Some(session()))
        }
        fn resolve_launch_spec(
            &self,
            _: &str,
        ) -> std::result::Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
            Ok(Some(ResolvedSessionLaunchSpec {
                session: session(),
                source_path: "/test/niri.desktop".into(),
                executable: "/bin/true".into(),
                argv: vec!["true".into()],
            }))
        }
    }
    struct PromptBackend(mpsc::Sender<AttemptCancelState>);
    impl LoginBackend for PromptBackend {
        fn login(
            &self,
            attempt: LoginAttempt,
        ) -> std::result::Result<StartedSession, LoginBackendError> {
            let _plan = attempt.exec_plan()?;
            let state = attempt.cancel.unwrap();
            self.0.send(state.clone()).unwrap();
            let binding = attempt.connection.unwrap();
            let transport = attempt.conversation.unwrap();
            let abort = Arc::clone(&transport);
            if state
                .set_pam_abort_hook(Some(Arc::new(move || abort.cancel())))
                .is_err()
            {
                let _ = state.ensure_pre_admission();
                return Err(LoginBackendError::InfrastructureFailed);
            }
            let response = transport.round_trip(prompt(&binding));
            let _ = state.set_pam_abort_hook(None);
            if response.is_err() || state.begin_commit().is_err() {
                let _ = state.request_cancel();
                let _ = state.confirm_recovery(RecoveryOutcome::Completed);
                return Err(LoginBackendError::InfrastructureFailed);
            }
            state.complete_commit().unwrap();
            Ok(StartedSession {
                username: attempt.username,
                session: attempt.session,
            })
        }
    }
    pub(super) fn prompt(b: &niralis_session::LoginRequestBinding) -> PamPrompt {
        PamPrompt {
            protocol_version: GREETER_PROTOCOL_VERSION,
            message_type: "pam_prompt".into(),
            connection_id: GreeterConnectionId::new_for_wire(b.connection_id.clone()),
            connection_epoch: b.connection_epoch,
            seat: SeatId::new_for_wire(b.seat.clone()),
            request_id: RequestId(b.request_id),
            transaction_id: format!("tx-{}", b.request_id),
            conversation_id: PamConversationId::new_for_wire(format!("pam-{}", b.request_id)),
            prompt_id: PamPromptId(1),
            sequence: 1,
            style: PamMessageStyle::PromptEchoOff,
            payload_len: 8,
            message: "Password".into(),
        }
    }
    pub(super) fn reply(p: &PamPrompt) -> PamReply {
        let response = PamPromptResponse::Secret(LoginSecret::new("test".into()));
        PamReply {
            protocol_version: GREETER_PROTOCOL_VERSION,
            message_type: "pam_prompt_response".into(),
            connection_id: p.connection_id.clone(),
            connection_epoch: p.connection_epoch,
            seat: p.seat.clone(),
            request_id: p.request_id,
            transaction_id: p.transaction_id.clone(),
            conversation_id: p.conversation_id.clone(),
            prompt_id: p.prompt_id,
            sequence: p.sequence,
            style: p.style,
            payload_len: response.encoded_len().unwrap(),
            response,
        }
    }
    pub(super) fn send(
        stream: &mut UnixStream,
        hello: &GreeterHandshakeResponse,
        id: u64,
        seq: u64,
        payload: GreeterRequest,
    ) {
        let message_type = match &payload {
            GreeterRequest::Login { .. } => "login",
            GreeterRequest::Cancel { .. } => "cancel",
            _ => "status",
        };
        write_json_line(
            stream,
            &GreeterRequestEnvelope {
                protocol_version: GREETER_PROTOCOL_VERSION,
                message_type: message_type.into(),
                connection_id: hello.connection_id.clone(),
                connection_epoch: hello.connection_epoch,
                seat: hello.seat.clone(),
                request_id: RequestId(id),
                sequence: seq,
                payload_len: serde_json::to_vec(&payload).unwrap().len(),
                payload,
            },
        )
        .unwrap();
    }
    pub(super) fn login() -> GreeterRequest {
        GreeterRequest::Login {
            username: "test".into(),
            session: SessionId::new_for_wire("niri".into()),
            secret: LoginSecret::new("test".into()),
        }
    }
    pub(super) fn read<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> T {
        serde_json::from_slice(&read_frame(stream).unwrap()).unwrap()
    }
    pub(super) fn hello(stream: &mut UnixStream) -> GreeterHandshakeResponse {
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write_json_line(
            stream,
            &GreeterHandshake {
                protocol_version: GREETER_PROTOCOL_VERSION,
                message_type: "handshake".into(),
            },
        )
        .unwrap();
        read(stream)
    }
