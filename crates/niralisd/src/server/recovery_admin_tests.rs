use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct CountingHandler(AtomicUsize);

impl RecoveryAdminHandler for CountingHandler {
    fn handle_recovery_admin(
        &self,
        _request: RecoveryAdminRequest,
    ) -> std::result::Result<RecoveryAdminResponse, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(RecoveryAdminResponse::RetryAccepted {
            record_id: "record-a".to_owned(),
            sequence: 4,
            attempt_id: 3,
        })
    }
}

fn retry_request(version: u16) -> Vec<u8> {
    serde_json::to_vec(&RecoveryAdminEnvelope {
        version,
        message: RecoveryAdminRequest::RetryVtDisallocate {
            seat: "seat0".to_owned(),
            record_id: "record-a".to_owned(),
            record_sequence: 3,
            acknowledge_indeterminate: None,
        },
    })
    .unwrap()
}

#[test]
fn request_v1_is_rejected_before_handler_or_ledger_effects() {
    let handler = CountingHandler::default();

    let response = response_for_packet(&retry_request(1), &handler);

    assert!(matches!(
        response,
        RecoveryAdminResponse::Rejected { ref reason, .. }
            if reason == "unsupported recovery administration protocol version"
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn request_v2_reaches_handler_and_response_uses_protocol_v2() {
    let handler = CountingHandler::default();

    let message = response_for_packet(&retry_request(2), &handler);
    let encoded = serde_json::to_vec(&RecoveryAdminEnvelope {
        version: RECOVERY_ADMIN_PROTOCOL_VERSION,
        message,
    })
    .unwrap();
    let decoded: RecoveryAdminEnvelope<RecoveryAdminResponse> =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded.version, 2);
    assert!(matches!(
        decoded.message,
        RecoveryAdminResponse::RetryAccepted { attempt_id: 3, .. }
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

// Historical source guard, verified in recovery_admin.rs at base commit
// 0cf77259172550fef06229e982fe73f87425df42: exact equality with protocol v1
// precedes handler dispatch. This fixture is not an old daemon binary/socket.
fn historical_v1_dispatch_fixture<H: RecoveryAdminHandler>(
    bytes: &[u8],
    handler: &H,
) -> RecoveryAdminResponse {
    match serde_json::from_slice::<RecoveryAdminEnvelope<RecoveryAdminRequest>>(bytes) {
        Ok(envelope) if envelope.version == 1 => handler
            .handle_recovery_admin(envelope.message)
            .unwrap_or_else(|reason| RecoveryAdminResponse::Rejected {
                reason,
                sequence: None,
            }),
        Ok(_) => RecoveryAdminResponse::Rejected {
            reason: "unsupported recovery administration protocol version".to_owned(),
            sequence: None,
        },
        Err(_) => RecoveryAdminResponse::Rejected {
            reason: "invalid recovery administration request".to_owned(),
            sequence: None,
        },
    }
}

#[test]
fn historical_v1_dispatch_fixture_rejects_v2_before_handler_effects() {
    let handler = CountingHandler::default();

    let response = historical_v1_dispatch_fixture(&retry_request(2), &handler);

    assert!(matches!(
        response,
        RecoveryAdminResponse::Rejected { ref reason, .. }
            if reason == "unsupported recovery administration protocol version"
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn profile_query_requires_v3_and_legacy_requests_remain_v2() {
    use niralis_session::profile_supervisor_candidate::AttemptBinding;
    let handler = CountingHandler::default();
    let query = |version| {
        serde_json::to_vec(&RecoveryAdminEnvelope {
            version,
            message: RecoveryAdminRequest::QueryProfile {
                binding: AttemptBinding {
                    seat: "seat0".into(),
                    lifecycle: "life".into(),
                    attempt: 7,
                    generation: 1,
                },
            },
        })
        .unwrap()
    };
    assert!(matches!(
        response_for_packet(&query(2), &handler),
        RecoveryAdminResponse::Rejected { .. }
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    assert!(matches!(
        response_for_packet(&query(3), &handler),
        RecoveryAdminResponse::RetryAccepted { .. }
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        response_for_packet(&retry_request(3), &handler),
        RecoveryAdminResponse::Rejected { .. }
    ));
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

#[cfg(test)] #[path = "recovery_admin_profile_dispatch_tests.rs"] mod recovery_admin_profile_dispatch_tests;

#[test]
fn d2_startup_query_requires_explicit_v4_without_downgrade() {
    let handler = CountingHandler::default();
    for version in [2, 3, 5] {
        let bytes = format!(r#"{{"version":{version},"message":"QueryStartup"}}"#);
        assert!(matches!(response_for_packet(bytes.as_bytes(), &handler), RecoveryAdminResponse::Rejected { .. }));
    }
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    let bytes = br#"{"version":4,"message":"QueryStartup"}"#;
    let _ = response_for_packet(bytes, &handler);
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}
