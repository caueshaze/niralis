#[cfg(test)]
mod pre_started_ack_tests {
    use super::*;

    fn transaction() -> niralis_session::WorkerTransactionIdentity {
        niralis_session::WorkerTransactionIdentity {
            transaction_id: "worker-test".into(),
            admission_attempt_id: 1,
            lifecycle_id: "worker-test".into(),
            seat: "seat0".into(),
            seat_generation: 1,
            stage: "scope_prepared".into(),
        }
    }

    fn read_ack(
        stream: &mut impl std::io::Read,
        worker_id: &str,
        pid: u32,
        nonce: &str,
        transaction: &niralis_session::WorkerTransactionIdentity,
    ) -> Result<(), SessionError> {
        let envelope = niralis_session::read_control_request(stream)?;
        match envelope.message {
            WorkerControlRequest::PayloadScopeRegistered {
                transaction: ack,
                worker_id: actual_worker_id,
                expected_worker_pid,
                registration_nonce,
            } if envelope.version == WORKER_CONTROL_PROTOCOL_VERSION
                && actual_worker_id == worker_id
                && expected_worker_pid == pid
                && registration_nonce == nonce
                && ack.matches_worker(transaction, "scope_registered", 1) => Ok(()),
            _ => Err(SessionError::WorkerProtocolFailed),
        }
    }

    #[test]
    fn correlated_ack_round_trips_before_started() {
        let transaction = transaction();
        let ack_transaction = transaction.clone();
        let mut bytes = Vec::new();
        niralis_session::write_control_request(&mut bytes, WorkerControlRequest::PayloadScopeRegistered {
            transaction: niralis_session::ControlTransactionIdentity::from_worker(&ack_transaction, "scope_registered", 1),
            worker_id: "worker-test".into(), expected_worker_pid: 42, registration_nonce: "nonce-test".into(),
        }).unwrap();
        let mut worker = std::io::Cursor::new(bytes);
        read_ack(
            &mut worker,
            "worker-test",
            42,
            "nonce-test",
            &transaction,
        )
        .unwrap();
    }

    #[test]
    fn divergent_ack_is_rejected() {
        let transaction = transaction();
        let ack_transaction = transaction.clone();
        let mut bytes = Vec::new();
        niralis_session::write_control_request(&mut bytes, WorkerControlRequest::PayloadScopeRegistered {
            transaction: niralis_session::ControlTransactionIdentity::from_worker(&ack_transaction, "scope_registered", 1),
            worker_id: "other-worker".into(), expected_worker_pid: 42, registration_nonce: "nonce-test".into(),
        }).unwrap();
        let mut worker = std::io::Cursor::new(bytes);
        assert_eq!(
            read_ack(
                &mut worker,
                "worker-test",
                42,
                "nonce-test",
                &transaction
            ),
            Err(SessionError::WorkerProtocolFailed)
        );
    }

    #[test]
    fn complete_ack_is_drained_before_hup_is_classified() {
        let transaction = transaction();
        let mut bytes = Vec::new();
        niralis_session::write_control_request(
            &mut bytes,
            WorkerControlRequest::PayloadScopeRegistered {
                transaction: niralis_session::ControlTransactionIdentity::from_worker(&transaction, "scope_registered", 1),
                worker_id: "worker-test".into(),
                expected_worker_pid: 42,
                registration_nonce: "nonce-test".into(),
            },
        )
        .unwrap();
        let mut worker = std::io::Cursor::new(bytes);
        assert_eq!(
            read_ack(
                &mut worker,
                "worker-test",
                42,
                "nonce-test",
                &transaction
            ),
            Ok(())
        );
    }
    #[test]
    fn prepare_is_correlated_and_never_an_ack() {
        let tx = transaction();
        let scope = niralis_session::PayloadScopeIdentity {
            unit_name: "niralis-payload-0123456789abcdef0123456789abcdef.scope".into(),
            invocation_id: "0123456789abcdef0123456789abcdef".into(),
            expected_uid: 1000,
            logind_session_id: niralis_session::LogindSessionId::new("fixture-c1".into()).unwrap(),
        };
        let prepare = |probe, nonce: &str| WorkerControlRequest::PrepareProbeCapability {
            transaction: niralis_session::ControlTransactionIdentity::from_worker(&tx, "prepare_probe_capability", 0),
            worker_id: "worker-test".into(), expected_worker_pid: 42, expected_probe_pid: probe,
            registration_nonce: nonce.into(), scope_identity: scope.clone(),
        };
        let ack = || WorkerControlRequest::PayloadScopeRegistered {
            transaction: niralis_session::ControlTransactionIdentity::from_worker(&tx, "scope_registered", 1),
            worker_id: "worker-test".into(), expected_worker_pid: 42, registration_nonce: "nonce".into(),
        };
        let step = |message, profile, prepared| classify_scope_control(message, "worker-test", 42, 77, "nonce", &tx, &scope, profile, prepared);
        assert_eq!(step(prepare(77, "nonce"), true, false), Ok(ScopeControlStep::Prepare));
        assert!(step(ack(), true, false).is_err());
        assert_eq!(step(ack(), true, true), Ok(ScopeControlStep::Ack));
        assert!(step(prepare(77, "nonce"), true, true).is_err());
        assert!(step(prepare(78, "nonce"), true, false).is_err());
        assert!(step(prepare(77, "wrong"), true, false).is_err());
        let mut wrong_scope = prepare(77, "nonce");
        if let WorkerControlRequest::PrepareProbeCapability { scope_identity, .. } = &mut wrong_scope {
            scope_identity.invocation_id = "ffffffffffffffffffffffffffffffff".into();
        }
        assert!(step(wrong_scope, true, false).is_err());
        let mut wrong_attempt = prepare(77, "nonce");
        if let WorkerControlRequest::PrepareProbeCapability { transaction, .. } = &mut wrong_attempt {
            transaction.admission_attempt_id += 1;
        }
        assert!(step(wrong_attempt, true, false).is_err());
        assert!(step(prepare(77, "nonce"), false, false).is_err());
        assert_eq!(step(ack(), false, false), Ok(ScopeControlStep::Ack));
        let mut bytes = Vec::new();
        niralis_session::write_control_request(&mut bytes, prepare(77, "nonce")).unwrap();
        let decoded = niralis_session::read_control_request(&mut std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(decoded.version, WORKER_CONTROL_PROTOCOL_VERSION);
        assert_eq!(step(decoded.message, true, false), Ok(ScopeControlStep::Prepare));
    }

}
