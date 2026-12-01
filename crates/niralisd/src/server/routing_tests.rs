#[cfg(test)]
mod routing_tests {
    include!("routing_test_support.rs");
    fn run(action: &str) {
        let (tx, rx) = mpsc::channel();
        let handler = DaemonHandler::new(
            Config::default(),
            PromptBackend(tx),
            Directories,
            Directories,
        );
        let (server, mut client) = UnixStream::pair().unwrap();
        let expected = GreeterIdentity {
            username: "test".into(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        std::thread::scope(|scope| {
            let _shutdown = ClientShutdown(client.try_clone().unwrap());
            let task = scope.spawn(|| handle_client(server, &handler, &expected, "seat0"));
            let hello = hello(&mut client);
            send(&mut client, &hello, 1, 1, login());
            let state = rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let p: PamPrompt = read(&mut client);
            match action {
                "cancel" => {
                    send(&mut client, &hello, 9, 2, login());
                    let busy: GreeterResponseEnvelope = read(&mut client);
                    assert_eq!(busy.request_id, niralis_protocol::RequestId(9));
                    assert_eq!(busy.result, NiralisResponse::Error { message: "login in progress".into() });
                    assert!(rx.try_recv().is_err());
                    send(
                        &mut client,
                        &hello,
                        2,
                        3,
                        GreeterRequest::Cancel {
                            request_id: RequestId(1),
                        },
                    );
                    let a: GreeterResponseEnvelope = read(&mut client);
                    let b: GreeterResponseEnvelope = read(&mut client);
                    assert_ne!(a.request_id, b.request_id);
                    let cancel = if a.request_id == RequestId(2) { a } else { b };
                    assert_eq!(
                        cancel.result,
                        NiralisResponse::Error {
                            message: "login cancellation accepted".into()
                        }
                    );
                    assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
                    // The same connection can authenticate again after cancellation.
                    send(&mut client, &hello, 3, 4, login());
                    let p2: PamPrompt = read(&mut client);
                    write_json_line(&mut client, &reply(&p2)).unwrap();
                    let result: GreeterResponseEnvelope = read(&mut client);
                    assert!(matches!(result.result, NiralisResponse::LoginOk { .. }));
                }
                "valid" => {
                    write_json_line(&mut client, &reply(&p)).unwrap();
                    let result: GreeterResponseEnvelope = read(&mut client);
                    assert_eq!(result.request_id, RequestId(1));
                    assert!(matches!(result.result, NiralisResponse::LoginOk { .. }));
                    send(
                        &mut client,
                        &hello,
                        2,
                        2,
                        GreeterRequest::Cancel {
                            request_id: RequestId(1),
                        },
                    );
                    let result: GreeterResponseEnvelope = read(&mut client);
                    assert_eq!(
                        result.result,
                        NiralisResponse::Error {
                            message: "request is not cancellable".into()
                        }
                    );
                }
                "eof" => {
                    client.shutdown(std::net::Shutdown::Both).unwrap();
                }
                "divergent" => {
                    let mut r = reply(&p);
                    r.transaction_id = "other".into();
                    write_json_line(&mut client, &r).unwrap();
                }
                "sequence" => {
                    send(
                        &mut client,
                        &hello,
                        2,
                        1,
                        GreeterRequest::Cancel {
                            request_id: RequestId(1),
                        },
                    );
                }
                "duplicate" => {
                    send(
                        &mut client,
                        &hello,
                        1,
                        2,
                        GreeterRequest::Cancel {
                            request_id: RequestId(1),
                        },
                    );
                }
                _ => unreachable!(),
            }
            client.shutdown(std::net::Shutdown::Both).unwrap();
            let result = task.join().unwrap();
            assert_eq!(result.is_ok(), matches!(action, "cancel" | "valid" | "eof"));
            assert_eq!(
                state.phase(),
                if action == "valid" {
                    AttemptCancelPhase::Committed
                } else {
                    AttemptCancelPhase::RecoveryCompleted
                }
            );
        });
    }
    #[test]
    fn socket_cancel_during_blocked_pam_and_retry() {
        run("cancel");
    }
    #[test]
    fn socket_disconnect_during_blocked_pam() {
        run("eof");
    }
    #[test]
    fn socket_pam_reply_correlates_and_commit_rejects_cancel() {
        run("valid");
    }
    #[test]
    fn socket_divergent_pam_cancels_attempt() {
        run("divergent");
    }
    #[test]
    fn socket_nonmonotonic_cancel_cancels_attempt() {
        run("sequence");
    }
    #[test]
    fn socket_duplicate_request_cancels_attempt() {
        run("duplicate");
    }
}
