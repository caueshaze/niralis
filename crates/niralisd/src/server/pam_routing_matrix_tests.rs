#[cfg(test)]
mod pam_routing_matrix_tests {
    use super::*;
    use niralis_protocol::*;
    use niralis_session::PamConversationTransport;
    use std::time::Duration;

    #[test]
    fn pam_router_rejects_every_identity_divergence_and_unblocks_on_cancel() {
        for field in [
            "connection",
            "epoch",
            "seat",
            "request",
            "transaction",
            "conversation",
            "prompt",
            "sequence",
            "style",
            "payload",
            "version",
        ] {
            let (server, mut client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let transport = SocketPamConversation::new(
                Arc::new(Mutex::new(server)),
                GreeterConnectionId::new_for_wire("connection".into()),
                1,
                SeatId::new_for_wire("seat0".into()),
            );
            transport.reset(1).unwrap();
            let prompt = super::routing_tests::prompt(&niralis_session::LoginRequestBinding {
                connection_id: "connection".into(),
                connection_epoch: 1,
                request_id: 1,
                seat: "seat0".into(),
            });
            std::thread::scope(|scope| {
                let _shutdown = super::routing_tests::ClientShutdown(client.try_clone().unwrap());
                let task = scope.spawn(|| transport.round_trip(prompt.clone()));
                let _: PamPrompt = super::routing_tests::read(&mut client);
                let mut reply = super::routing_tests::reply(&prompt);
                match field {
                    "connection" => {
                        reply.connection_id = GreeterConnectionId::new_for_wire("wrong".into())
                    }
                    "epoch" => reply.connection_epoch += 1,
                    "seat" => reply.seat = SeatId::new_for_wire("seat1".into()),
                    "request" => reply.request_id.0 += 1,
                    "transaction" => reply.transaction_id.push('x'),
                    "conversation" => {
                        reply.conversation_id = PamConversationId::new_for_wire("wrong".into())
                    }
                    "prompt" => reply.prompt_id.0 += 1,
                    "sequence" => reply.sequence += 1,
                    "style" => {
                        reply.style = PamMessageStyle::PromptEchoOn;
                        reply.response = PamPromptResponse::Text("test".into());
                        reply.payload_len = reply.response.encoded_len().unwrap();
                    }
                    "payload" => reply.payload_len += 1,
                    "version" => reply.protocol_version += 1,
                    _ => unreachable!(),
                }
                assert!(transport.deliver(reply).is_err(), "{field}");
                transport.cancel();
                assert!(task.join().unwrap().is_err());
            });
        }
    }
    #[test]
    fn pam_router_rejects_unsolicited_and_duplicate_responses() {
        let (server, mut client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let transport = SocketPamConversation::new(
            Arc::new(Mutex::new(server)),
            GreeterConnectionId::new_for_wire("connection".into()),
            1,
            SeatId::new_for_wire("seat0".into()),
        );
        transport.reset(1).unwrap();
        let prompt = super::routing_tests::prompt(&niralis_session::LoginRequestBinding {
            connection_id: "connection".into(),
            connection_epoch: 1,
            request_id: 1,
            seat: "seat0".into(),
        });
        assert!(transport
            .deliver(super::routing_tests::reply(&prompt))
            .is_err());
        std::thread::scope(|scope| {
            let _shutdown = super::routing_tests::ClientShutdown(client.try_clone().unwrap());
            let task = scope.spawn(|| transport.round_trip(prompt.clone()));
            let _: PamPrompt = super::routing_tests::read(&mut client);
            transport
                .deliver(super::routing_tests::reply(&prompt))
                .unwrap();
            assert!(transport
                .deliver(super::routing_tests::reply(&prompt))
                .is_err());
            assert!(task.join().unwrap().is_ok());
        });
    }
}
