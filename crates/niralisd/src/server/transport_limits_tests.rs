#[cfg(test)]
mod transport_limits_tests {
    use super::routing_tests::{hello, read, send};
    use super::*;
    use niralis_protocol::{GreeterRequest, NiralisResponse};
    struct Echo;
    impl RequestHandler for Echo {
        fn handle(&self, _: NiralisRequest) -> NiralisResponse {
            NiralisResponse::Error {
                message: "ok".into(),
            }
        }
    }
    #[test]
    fn connection_request_history_has_a_finite_limit() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let identity = GreeterIdentity {
            username: "test".into(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        std::thread::scope(|scope| {
            let _shutdown = super::routing_tests::ClientShutdown(client.try_clone().unwrap());
            let task = scope.spawn(|| handle_client(server, &Echo, &identity, "seat0"));
            let h = hello(&mut client);
            for id in 1..=4096 {
                send(&mut client, &h, id, id, GreeterRequest::Status);
                let r: GreeterResponseEnvelope = read(&mut client);
                assert_eq!(r.request_id.0, id);
            }
            send(&mut client, &h, 4097, 4097, GreeterRequest::Status);
            assert!(read_frame(&mut client).is_err());
            assert!(matches!(
                task.join().unwrap(),
                Err(NiralisdError::ProtocolRejected("request limit reached"))
            ));
        });
    }
    #[test]
    fn oversized_frames_are_rejected_by_the_single_reader() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let task = scope.spawn(move || read_frame(&mut server));
            let _ = client.write_all(&vec![b'x'; MAX_GREETER_FRAME_BYTES + 1]);
            assert!(matches!(
                task.join().unwrap(),
                Err(NiralisdError::FrameTooLarge)
            ));
        });
    }
}
