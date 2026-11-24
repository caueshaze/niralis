#[cfg(test)]
mod tests {
    use super::{read_password_line, response_error, retry_accepted_summary};
    use niralis_protocol::{NiralisResponse, SessionInfo, SessionKind};
    use std::io::Cursor;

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
            "recovery attempt 7 finalized record-abc at sequence 12; V1.2.14+ daemons finalize conservatively and retain the kernel VT structure (no VT deallocation). Keep daemon and CLI on matching revisions; older daemons may deallocate."
        );
        assert!(!summary.contains("VT_DISALLOCATE"));
        assert!(!summary.contains("deallocated"));
    }
}
