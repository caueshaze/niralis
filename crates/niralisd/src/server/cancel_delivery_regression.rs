#[cfg(test)]
mod cancel_delivery_regression {
    use super::*;
    use niralis_protocol::*;
    use niralis_session::PamConversationTransport;
    use std::time::Duration;

    #[derive(Default)]
    struct Handler(Mutex<Option<Arc<dyn PamConversationTransport>>>);
    impl RequestHandler for Handler {
        fn handle(&self, _: NiralisRequest) -> NiralisResponse {
            unreachable!()
        }
        fn handle_authenticated_with_transport(
            &self,
            a: &GreeterConnectionAuthority,
            id: u64,
            _: NiralisRequest,
            transport: Arc<dyn PamConversationTransport>,
        ) -> NiralisResponse {
            *self.0.lock().unwrap() = Some(transport.clone());
            let prompt = PamPromptEnvelope {
                protocol_version: GREETER_PROTOCOL_VERSION,
                message_type: "pam_prompt".into(),
                connection_id: a.connection_id().clone(),
                connection_epoch: a.connection_epoch(),
                seat: a.seat().clone(),
                request_id: RequestId(id),
                transaction_id: "tx".into(),
                conversation_id: PamConversationId::new_for_wire("pam".into()),
                prompt_id: PamPromptId(1),
                sequence: 1,
                style: PamMessageStyle::PromptEchoOff,
                payload_len: 8,
                message: "Password".into(),
            };
            let _ = transport.round_trip(prompt);
            NiralisResponse::Error {
                message: "login stopped".into(),
            }
        }
        fn cancel_authenticated(
            &self,
            _: &GreeterConnectionAuthority,
            _: u64,
            _: u64,
        ) -> NiralisResponse {
            self.0.lock().unwrap().as_ref().unwrap().cancel();
            NiralisResponse::Error {
                message: "cancel delivered".into(),
            }
        }
        fn connection_closed(&self, _: &GreeterConnectionAuthority) {
            if let Some(t) = self.0.lock().unwrap().as_ref() {
                t.cancel();
            }
        }
    }
    fn envelope(
        h: &GreeterHandshakeResponse,
        id: u64,
        payload: GreeterRequest,
    ) -> GreeterRequestEnvelope {
        GreeterRequestEnvelope {
            protocol_version: GREETER_PROTOCOL_VERSION,
            message_type: if id == 1 { "login" } else { "cancel" }.into(),
            connection_id: h.connection_id.clone(),
            connection_epoch: h.connection_epoch,
            seat: h.seat.clone(),
            request_id: RequestId(id),
            sequence: id,
            payload_len: serde_json::to_vec(&payload).unwrap().len(),
            payload,
        }
    }
    #[test]
    fn cancel_is_dispatched_while_login_waits_for_pam_response() {
        let handler = Handler::default();
        let expected = GreeterIdentity {
            username: "test".into(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        let (server, mut client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        std::thread::scope(|scope| {
            let server = scope.spawn(|| handle_client(server, &handler, &expected, "seat0"));
            write_json_line(
                &mut client,
                &GreeterHandshake {
                    protocol_version: GREETER_PROTOCOL_VERSION,
                    message_type: "handshake".into(),
                },
            )
            .unwrap();
            let hello: GreeterHandshakeResponse =
                serde_json::from_slice(&read_frame(&mut client).unwrap()).unwrap();
            write_json_line(
                &mut client,
                &envelope(
                    &hello,
                    1,
                    GreeterRequest::Login {
                        username: "test".into(),
                        session: SessionId::new_for_wire("niri".into()),
                        secret: LoginSecret::new("test".into()),
                    },
                ),
            )
            .unwrap();
            let _: PamPromptEnvelope =
                serde_json::from_slice(&read_frame(&mut client).unwrap()).unwrap();
            write_json_line(
                &mut client,
                &envelope(
                    &hello,
                    2,
                    GreeterRequest::Cancel {
                        request_id: RequestId(1),
                    },
                ),
            )
            .unwrap();
            let mut delivered = false;
            for _ in 0..2 {
                let Ok(frame) = read_frame(&mut client) else {
                    break;
                };
                let response: GreeterResponseEnvelope = serde_json::from_slice(&frame).unwrap();
                if response.request_id == RequestId(2) {
                    delivered = true;
                    break;
                }
            }
            client.shutdown(std::net::Shutdown::Both).unwrap();
            let _ = server.join().unwrap();
            assert!(
                delivered,
                "Cancel was consumed as a PAM reply instead of being dispatched"
            );
        });
    }
}
