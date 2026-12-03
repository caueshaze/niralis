#[cfg(test)]
mod tests {
    use super::{
        read_password_line, response_error, retry_accepted_summary,
        send_recovery_request_on_socket, CliError,
    };
    use niralis_protocol::{NiralisResponse, SessionInfo, SessionKind};
    use niralis_session::{
        RecoveryAdminEnvelope, RecoveryAdminRequest, RecoveryAdminResponse,
        RecoveryOperationState, RecoveryOperationLedger, RecoveryVtInspection,
        RECOVERY_ADMIN_PROTOCOL_VERSION,
    };
    use std::io::Cursor;
    use std::os::fd::{FromRawFd, OwnedFd};

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        let result = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(result, 0);
        // SAFETY: socketpair returned two fresh descriptors.
        unsafe {
            (
                OwnedFd::from_raw_fd(fds[0]),
                OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    fn recv_packet(fd: &OwnedFd) -> Vec<u8> {
        let mut buffer = vec![0_u8; 16 * 1024];
        let received = unsafe {
            libc::recv(
                std::os::fd::AsRawFd::as_raw_fd(fd),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        assert!(received > 0 && received as usize <= buffer.len());
        buffer.truncate(received as usize);
        buffer
    }

    fn send_packet(fd: &OwnedFd, bytes: &[u8]) {
        let sent = unsafe {
            libc::send(
                std::os::fd::AsRawFd::as_raw_fd(fd),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
            )
        };
        assert_eq!(sent as usize, bytes.len());
    }

    #[test]
    fn password_stdin_preserves_password_bytes_except_line_ending() {
        for (input, expected) in [
            ("secret\n", "secret"),
            ("secret\r\n", "secret"),
            ("secret", "secret"),
            ("\n", ""),
            (" senha ", " senha "),
        ] {
            assert_eq!(read_password_line(Cursor::new(input)).unwrap(), expected);
        }
    }

    #[test]
    fn password_stdin_rejects_immediate_eof() {
        assert!(read_password_line(Cursor::new("")).is_err());
    }

    #[test]
    fn negative_login_responses_are_cli_errors() {
        let cases = [
            (
                NiralisResponse::SessionUnavailable {
                    message: "unknown session".to_owned(),
                },
                "login session unavailable: unknown session",
            ),
            (
                NiralisResponse::LoginFailed {
                    message: "authentication failed".to_owned(),
                },
                "login failed: authentication failed",
            ),
            (
                NiralisResponse::Error {
                    message: "failed to start session".to_owned(),
                },
                "daemon rejected login: failed to start session",
            ),
        ];

        for (response, expected) in cases {
            let error = response_error(&response).expect("negative response must fail");
            assert_eq!(error.to_string(), expected);
        }

        assert!(response_error(&NiralisResponse::LoginOk {
            session: SessionInfo {
                id: "niri".to_owned(),
                name: "Niri".to_owned(),
                kind: SessionKind::Wayland,
            },
        })
        .is_none());
    }

    #[test]
    fn retry_vt_summary_says_structure_is_retained_without_deallocation() {
        let summary = retry_accepted_summary(7, "record-abc", 12);

        assert_eq!(
            summary,
            "recovery protocol v2: RetryAccepted recorded attempt 7 for record-abc at sequence 12; this confirms request acceptance only, not VT finalization or seat release. Inspect the record to verify Retained/Failed and seat state."
        );
        assert!(summary.contains("request acceptance only"));
        assert!(!summary.contains("finalized successfully"));
    }

    #[test]
    fn cli_v2_sends_one_v2_request_and_decodes_v2_retained_response() {
        let (client, server) = seqpacket_pair();
        let server_thread = std::thread::spawn(move || {
            let packet = recv_packet(&server);
            let request: RecoveryAdminEnvelope<RecoveryAdminRequest> =
                serde_json::from_slice(&packet).unwrap();
            assert_eq!(request.version, 2);
            assert!(matches!(request.message, RecoveryAdminRequest::InspectVt { .. }));
            send_packet(
                &server,
                &serde_json::to_vec(&RecoveryAdminEnvelope {
                    version: 2,
                    message: RecoveryAdminResponse::Inspection(Box::new(RecoveryVtInspection {
                        seat: "seat0".to_owned(),
                        record_id: "record-a".to_owned(),
                        sequence: 4,
                        target_vt: 7,
                        quarantine_reason: None,
                        operation_ledger: RecoveryOperationLedger {
                            payload_kill: RecoveryOperationState::NotStarted,
                            supervisor_unref: RecoveryOperationState::NotStarted,
                            logind_termination: RecoveryOperationState::NotStarted,
                            selinux_restore: RecoveryOperationState::NotStarted,
                            vt_activation: RecoveryOperationState::NotStarted,
                            vt_disallocate: RecoveryOperationState::Retained { attempt_id: 3 },
                            runtime_release: RecoveryOperationState::Confirmed { attempt_id: 4 },
                            record_resolution: RecoveryOperationState::Confirmed { attempt_id: 5 },
                        },
                        provenance: None,
                        attempts: Vec::new(),
                    })),
                })
                .unwrap(),
            );
        });
        let request = RecoveryAdminRequest::InspectVt {
            seat: "seat0".to_owned(),
            record_id: "record-a".to_owned(),
        };

        let response = send_recovery_request_on_socket(&client, &request).unwrap();

        assert!(matches!(
            response,
            RecoveryAdminResponse::Inspection(inspection)
                if inspection.operation_ledger.vt_disallocate == RecoveryOperationState::Retained { attempt_id: 3 }
        ));
        server_thread.join().unwrap();
        assert_eq!(RECOVERY_ADMIN_PROTOCOL_VERSION, 2);
    }

    #[test]
    fn cli_v2_does_not_fallback_when_daemon_replies_with_v1() {
        let (client, server) = seqpacket_pair();
        let server_thread = std::thread::spawn(move || {
            let packet = recv_packet(&server);
            let request: RecoveryAdminEnvelope<RecoveryAdminRequest> =
                serde_json::from_slice(&packet).unwrap();
            assert_eq!(request.version, 2);
            send_packet(
                &server,
                &serde_json::to_vec(&RecoveryAdminEnvelope {
                    version: 1,
                    message: RecoveryAdminResponse::Rejected {
                        reason: "unsupported recovery administration protocol version".to_owned(),
                        sequence: None,
                    },
                })
                .unwrap(),
            );
            let mut buffer = [0_u8; 32];
            let second = unsafe {
                libc::recv(
                    std::os::fd::AsRawFd::as_raw_fd(&server),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            assert_eq!(second, 0, "client sent an unexpected fallback request");
        });
        let request = RecoveryAdminRequest::RetryVtDisallocate {
            seat: "seat0".to_owned(),
            record_id: "record-a".to_owned(),
            record_sequence: 3,
            acknowledge_indeterminate: None,
        };

        let error = send_recovery_request_on_socket(&client, &request).unwrap_err();
        drop(client);

        assert!(matches!(error, CliError::RecoveryProtocol(ref reason) if reason == "unsupported response version"));
        server_thread.join().unwrap();
    }
    #[test]
    fn cli_profile_query_uses_v3_without_authorizing_release() {
        use niralis_session::profile_supervisor_candidate::{AttemptBinding, ProfileReservationOutcome};
        let (client, server) = seqpacket_pair();
        let worker = std::thread::spawn(move || {
            let request: RecoveryAdminEnvelope<RecoveryAdminRequest> = serde_json::from_slice(&recv_packet(&server)).unwrap();
            assert_eq!(request.version, 3);
            assert!(matches!(request.message, RecoveryAdminRequest::QueryProfile { .. }));
            send_packet(&server, &serde_json::to_vec(&RecoveryAdminEnvelope { version: 3, message: RecoveryAdminResponse::ProfileRetention { outcome: ProfileReservationOutcome::Retained } }).unwrap());
        });
        let request = RecoveryAdminRequest::QueryProfile { binding: AttemptBinding { seat: "seat0".into(), lifecycle: "transaction".into(), attempt: 5, generation: 1 } };
        assert!(matches!(send_recovery_request_on_socket(&client, &request).unwrap(), RecoveryAdminResponse::ProfileRetention { outcome: ProfileReservationOutcome::Retained }));
        worker.join().unwrap();
    }
}
