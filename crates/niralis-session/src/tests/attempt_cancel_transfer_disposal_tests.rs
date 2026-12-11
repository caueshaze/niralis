use super::*;

    #[test]
    fn timed_out_capture_cannot_claim_recovery_completed() {
        let s = state();
        s.begin_operation(111).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        s.fail_operation_indeterminate(111).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
        assert!(s.authorize_commit().is_err());
    }
    #[test]
    fn transfer_requires_matching_attempt_live_probe_and_never_confirms_unproved_disposal() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let s = state();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        s.begin_operation(121).unwrap();
        s.complete_executable_capture(121, fd, [8; 32]).unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let other = AttemptCancelIdentity::new(1, 1).unwrap();
        assert_eq!(
            s.send_executable_to_probe(other, &sender, &[5; 32]),
            Err(AttemptCancelError::IdentityMismatch)
        );
        assert_eq!(
            s.send_executable_to_probe(s.identity(), &sender, &[5; 32]),
            Err(AttemptCancelError::InvalidTransition)
        );
        s.begin_reservation_with_executable(122).unwrap();
        s.complete_operation(122, true).unwrap();
        s.begin_spawn(123).unwrap();
        let aborted = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&aborted);
        s.complete_spawn(
            123,
            true,
            Some(Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
            })),
        )
        .unwrap();
        assert_eq!(
            s.send_executable_to_probe(s.identity(), &sender, &[5; 32]),
            Ok([8; 32])
        );
        assert_eq!(
            s.send_executable_to_probe(s.identity(), &sender, &[5; 32]),
            Err(AttemptCancelError::InvalidTransition)
        );
        let received = crate::capability_transport::receive(&receiver, &[5; 32]).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(aborted.load(Ordering::SeqCst), 1);
        assert_eq!(
            s.confirm_recovery(RecoveryOutcome::Completed),
            Err(AttemptCancelError::InvalidTransition)
        );
        drop(received);
        s.confirm_recovery(RecoveryOutcome::Indeterminate).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    }
    #[test]
    fn failed_transfer_marks_remote_ownership_uncertain_on_stream() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let s = state();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        s.begin_operation(131).unwrap();
        s.complete_executable_capture(131, fd, [6; 32]).unwrap();
        s.begin_reservation_with_executable(132).unwrap();
        s.complete_operation(132, true).unwrap();
        s.begin_spawn(133).unwrap();
        s.complete_spawn(133, true, Some(Arc::new(|| {}))).unwrap();
        let (unconnected, peer) = UnixStream::pair().unwrap();
        drop(peer);
        assert_eq!(
            s.send_executable_to_probe(s.identity(), &unconnected, &[3; 32]),
            Err(AttemptCancelError::InvalidTransition)
        );
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert!(s.confirm_recovery(RecoveryOutcome::Completed).is_err());
        s.confirm_recovery(RecoveryOutcome::Indeterminate).unwrap();
    }
    #[test]
    fn remote_reference_stays_indeterminate_even_if_local_effect_disappears() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        let s = state();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        s.begin_operation(201).unwrap();
        s.complete_executable_capture(201, fd, [8; 32]).unwrap();
        s.begin_reservation_with_executable(202).unwrap();
        s.complete_operation(202, true).unwrap();
        s.begin_spawn(203).unwrap();
        s.complete_spawn(203, true, Some(Arc::new(|| {}))).unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        s.send_executable_to_probe(s.identity(), &sender, &[5; 32]).unwrap();
        let remote = crate::capability_transport::receive(&receiver, &[5; 32]).unwrap();
        // Simulate loss of local effect evidence; it cannot erase remote risk.
        s.inner.lock().unwrap().effect_active = false;
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert!(s.begin_commit().is_err());
        assert_ne!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert!(s.confirm_recovery(RecoveryOutcome::Completed).is_err());
        s.confirm_recovery(RecoveryOutcome::Failed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
        drop(remote);
    }


    #[cfg(feature = "supervisor-test-fixtures")]
    fn fixture_sent_state() -> (AttemptCancelState, std::os::unix::net::UnixStream) {
        use std::os::unix::net::UnixStream;
        let s = state();
        let fd: std::os::fd::OwnedFd = tempfile::tempfile().unwrap().into();
        s.begin_operation(301).unwrap();
        s.complete_executable_capture(301, fd, [8; 32]).unwrap();
        s.begin_reservation_with_executable(302).unwrap();
        s.complete_operation(302, true).unwrap();
        s.begin_spawn(303).unwrap();
        s.complete_spawn(303, true, Some(Arc::new(|| {}))).unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        s.send_executable_to_probe(s.identity(), &sender, &[5; 32]).unwrap();
        s.dispose_local_after_probe_send(s.identity()).unwrap();
        drop(sender);
        (s, receiver)
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    #[test]
    fn fixture_cancel_with_queued_fd_cannot_authorize_commit_or_complete_recovery() {
        let (s, receiver) = fixture_sent_state();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert!(s.begin_fixture_probe_commit().is_err());
        assert!(s.confirm_recovery(RecoveryOutcome::Completed).is_err());
        let queued = crate::capability_transport::receive(&receiver, &[5; 32]).unwrap();
        drop(queued);
        drop(receiver);
        s.confirm_recovery(RecoveryOutcome::Indeterminate).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    #[test]
    fn fixture_commit_retains_uncertainty_until_supervisor_registration() {
        let (s, receiver) = fixture_sent_state();
        let remote = crate::capability_transport::receive(&receiver, &[5; 32]).unwrap();
        s.begin_fixture_probe_commit().unwrap();
        assert!(s.remote_executable_unconfirmed());
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedCommitted);
        assert!(s.complete_commit().is_err());
        drop(remote);
        drop(receiver);
        s.complete_fixture_probe_commit().unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::Committed);
        assert!(!s.remote_executable_unconfirmed());
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    #[test]
    fn fixture_lost_registration_reply_stays_indeterminate_even_after_peer_closes() {
        let (s, receiver) = fixture_sent_state();
        s.begin_fixture_probe_commit().unwrap();
        drop(receiver);
        s.fail_commit(RecoveryOutcome::Completed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
        assert!(s.remote_executable_unconfirmed());
        assert!(s.complete_fixture_probe_commit().is_err());
    }

    #[cfg(feature = "supervisor-test-fixtures")]
    #[test]
    fn composite_disposal_requires_every_reference_and_is_attempt_bound() {
        use super::super::DirectCapabilityDisposalFacts;
        let (state, receiver) = fixture_sent_state();
        let identity = state.identity();
        state.bind_direct_probe_identity(identity, &[5; 32], &[8; 32], 4242).unwrap();
        state.request_cancel();
        let incomplete = DirectCapabilityDisposalFacts {
            attempt: identity, binding: [5; 32], verity_digest: [8; 32], probe_pid: 4242,
            scope: crate::profile_supervisor_candidate::AttemptBinding {
                seat: "seat0".into(), lifecycle: "fixture-lifecycle".into(),
                attempt: identity.attempt_id, generation: 2,
            },
            local_reference_closed: true,
            launcher_endpoint_exclusive_and_closed: true,
            probe_endpoint_exclusive_and_closed: true,
            queued_references_discarded: false,
            exact_probe_and_carriers_terminated: true,
            no_export_invariant_held: true,
        };
        assert!(incomplete.clone().prove().is_err());
        assert!(DirectCapabilityDisposalFacts { no_export_invariant_held: false, queued_references_discarded: true, ..incomplete.clone() }.prove().is_err());
        assert!(DirectCapabilityDisposalFacts { launcher_endpoint_exclusive_and_closed: false, queued_references_discarded: true, ..incomplete.clone() }.prove().is_err());
        assert!(DirectCapabilityDisposalFacts { probe_endpoint_exclusive_and_closed: false, queued_references_discarded: true, ..incomplete.clone() }.prove().is_err());
        assert!(DirectCapabilityDisposalFacts { exact_probe_and_carriers_terminated: false, queued_references_discarded: true, ..incomplete.clone() }.prove().is_err());
        assert!(DirectCapabilityDisposalFacts { local_reference_closed: false, queued_references_discarded: true, ..incomplete.clone() }.prove().is_err());
        drop(receiver); // closing the synthetic endpoint discards its queued SCM_RIGHTS ref
        let proof = DirectCapabilityDisposalFacts { queued_references_discarded: true, ..incomplete }
            .prove().unwrap();
        state.complete_direct_disposal(proof).unwrap();
        assert!(!state.remote_executable_unconfirmed());
        state.confirm_recovery(RecoveryOutcome::Completed).unwrap();
        assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
    }
