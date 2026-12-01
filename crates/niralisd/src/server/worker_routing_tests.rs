#[cfg(all(test, feature = "supervisor-test-fixtures"))]
mod worker_routing_tests {
    use super::routing_tests::{hello, login, read, send, Directories};
    use super::*;
    use crate::{config::Config, handler::DaemonHandler, login_backend::PamWorkerLoginBackend};
    use niralis_protocol::{GreeterRequest, NiralisResponse, RequestId};
    use niralis_session::{WorkerRequest, WorkerResponse, WorkerSessionLauncher};
    use std::os::{fd::FromRawFd, unix::fs::PermissionsExt};
    use std::time::Duration;

    #[test]
    fn fixture_worker() {
        if std::env::var_os("NIRALIS_P3_FIXTURE_PID").is_none() {
            return;
        }
        std::fs::write(
            std::env::var_os("NIRALIS_P3_FIXTURE_PID").unwrap(),
            std::process::id().to_string(),
        )
        .unwrap();
        let env = niralis_session::read_envelope::<WorkerRequest, _>(&mut std::io::stdin().lock())
            .unwrap();
        let WorkerRequest::PamSession(request) = env.message else {
            panic!("expected PAM request")
        };
        let mut output = std::fs::File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(4) });
        let mut tx = *request.transaction.clone();
        tx.stage = "preparing".into();
        niralis_session::write_envelope(
            &mut output,
            WorkerResponse::Preparing {
                worker_id: request.worker_id.clone(),
                transaction: tx,
            },
        )
        .unwrap();
        let binding = request.connection.unwrap();
        let mut prompt = super::routing_tests::prompt(&binding);
        prompt.conversation_id =
            niralis_protocol::PamConversationId::new_for_wire(format!("pam-{}", request.worker_id));
        prompt.transaction_id = request.transaction.transaction_id.clone();
        niralis_session::write_envelope(
            &mut output,
            WorkerResponse::PamPrompt {
                worker_id: request.worker_id,
                expected_worker_pid: std::process::id(),
                transaction: *request.transaction,
                prompt,
            },
        )
        .unwrap();
        output.flush().unwrap();
        loop {
            std::thread::park();
        }
    }

    fn run(action: &str) {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("worker.pid");
        let script = dir.path().join("worker.sh");
        std::fs::write(&script, format!("#!/bin/sh\nexec 4>&1 1>/dev/null\nexec '{}' --exact server::worker_routing_tests::fixture_worker --nocapture\n", std::env::current_exe().unwrap().display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut launcher = WorkerSessionLauncher::new(
            script,
            dir.path().join("child"),
            dir.path().join("probe"),
            Duration::from_secs(4),
            vec![(
                "NIRALIS_P3_FIXTURE_PID".into(),
                pid_file.to_string_lossy().into_owned(),
            )],
        )
        .unwrap();
        launcher.use_supervisor_test_fixture_for_test();
        launcher.use_inherited_supervisor_control_for_test();
        let records = launcher.fixture_admission_directory_for_test().unwrap();
        let backend = PamWorkerLoginBackend::new(launcher, "niralis".into());
        // The fixture registry discovers seats lazily on first reservation.
        // A conversation-less fixture attempt rolls back before the socket test;
        // this supplies the known Free seat required by the real handshake.
        use crate::login_backend::{LoginAttempt, LoginBackend};
        use niralis_discovery::SessionDirectory;
        assert!(backend
            .login(LoginAttempt {
                cancel: None,
                username: "test".into(),
                password: zeroize::Zeroizing::new("test".into()),
                session: Directories.find_session("niri").unwrap().unwrap(),
                launch_mode: niralis_discovery::LaunchMode::Traditional,
                launch_spec: Directories.resolve_launch_spec("niri").unwrap(),
                prepared_launch: None,
                consumed_binding: None,
                attempt_id: 900,
                seat_generation: None,
                connection: Some(niralis_session::LoginRequestBinding {
                    connection_id: "warmup".into(),
                    connection_epoch: 1,
                    request_id: 900,
                    seat: "seat0".into()
                }),
                conversation: None,
            })
            .is_err());
        assert_eq!(backend.seat_generation("seat0"), Some(2));
        let handler = DaemonHandler::new(Config::default(), backend, Directories, Directories);
        let expected = GreeterIdentity {
            username: "test".into(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        let (server, mut client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let _shutdown = super::routing_tests::ClientShutdown(client.try_clone().unwrap());
            let task = scope.spawn(|| handle_client(server, &handler, &expected, "seat0"));
            let hello = hello(&mut client);
            send(&mut client, &hello, 1, 1, login());
            let prompt: PamPrompt = read(&mut client);
            assert_eq!(prompt.request_id, RequestId(1));
            let pid: u32 = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();
            assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
            assert_eq!(std::fs::read_dir(&records).unwrap().count(), 1);
            match action {
                "cancel" => {
                    send(
                        &mut client,
                        &hello,
                        2,
                        2,
                        GreeterRequest::Cancel {
                            request_id: RequestId(1),
                        },
                    );
                    let a: GreeterResponseEnvelope = read(&mut client);
                    let b: GreeterResponseEnvelope = read(&mut client);
                    assert_ne!(a.request_id, b.request_id);
                    assert!(!matches!(a.result, NiralisResponse::LoginOk { .. }));
                    assert!(!matches!(b.result, NiralisResponse::LoginOk { .. }));
                }
                "divergent" => {
                    let mut reply = super::routing_tests::reply(&prompt);
                    reply.prompt_id.0 += 1;
                    write_json_line(&mut client, &reply).unwrap();
                }
                "eof" => {}
                _ => unreachable!(),
            }
            client.shutdown(std::net::Shutdown::Both).unwrap();
            assert_eq!(task.join().unwrap().is_ok(), action != "divergent");
            assert!(
                !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "worker must be killed and reaped before connection join"
            );
            assert_eq!(std::fs::read_dir(&records).unwrap().count(), 0);
            assert_eq!(
                handler.seat_generation(&niralis_protocol::SeatId::new_for_wire("seat0".into())),
                Some(3)
            );
        });
    }
    #[test]
    fn production_pam_backend_socket_cancel_kills_reaps_and_rolls_back() {
        run("cancel");
    }
    #[test]
    fn production_pam_backend_socket_eof_kills_reaps_and_rolls_back() {
        run("eof");
    }
    #[test]
    fn production_pam_backend_divergent_reply_kills_reaps_and_rolls_back() {
        run("divergent");
    }
}
