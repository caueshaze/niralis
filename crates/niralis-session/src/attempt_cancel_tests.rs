#[cfg(test)]
mod tests {
    use crate::attempt_cancel::*;
    fn state() -> AttemptCancelState {
        let (s, _) = AttemptCancelState::new(AttemptCancelIdentity::new(1, 1).unwrap());
        s
    }
    #[test]
    fn cancel_commit_are_mutually_exclusive_and_terminal() {
        let s = state();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
        s.confirm_recovery(RecoveryOutcome::Completed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedTerminal);
    }
    #[test]
    fn commit_winner_rejects_cancel() {
        let s = state();
        s.authorize_commit().unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedCommitted);
    }
    #[test]
    fn accepted_and_in_flight_cancellation_cannot_commit() {
        let s = state();
        s.begin_operation(11).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
        s.complete_operation(11, false).unwrap();
        assert_eq!(s.authorize_commit(), Err(AttemptCancelError::Terminal));
    }
    #[test]
    fn in_flight_operation_remains_owned_until_completion() {
        let s = state();
        s.begin_operation(9).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.phase(), AttemptCancelPhase::CancelAccepted);
        s.complete_operation(9, true).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryInFlight);
        assert_eq!(s.confirm_recovery(RecoveryOutcome::Indeterminate), Ok(()));
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    }
    #[test]
    fn mismatch_reuse_and_repeated_requests_are_safe() {
        let s = state();
        s.begin_operation(3).unwrap();
        assert_eq!(
            s.complete_operation(4, true),
            Err(AttemptCancelError::IdentityMismatch)
        );
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(s.request_cancel(), CancellationRequest::AlreadyRequested);
        assert!(s.complete_operation(3, false).is_ok());
        assert_eq!(s.begin_operation(4), Err(AttemptCancelError::Terminal));
    }
    #[test]
    fn operation_without_effect_can_confirm_cancel() {
        let s = state();
        s.begin_operation(7).unwrap();
        s.request_cancel();
        s.complete_operation(7, false).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }

    #[test]
    fn spawn_and_pam_hooks_fire_outside_lock_on_cancel() {
        let s = state();
        let hook_probe = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let s_hook = s.clone();
        let worker_log = Arc::clone(&hook_probe);
        let pam_log = Arc::clone(&hook_probe);

        s.begin_operation(1).unwrap();
        s.complete_operation(1, true).unwrap();
        s.begin_spawn(2).unwrap();
        let phase = s
            .complete_spawn(
                2,
                true,
                Some(Arc::new(move || {
                    // Assert AttemptCancelState internal mutex is not held while hook executes.
                    let _ = s_hook.phase();
                    worker_log.lock().unwrap().push("worker");
                })),
            )
            .unwrap();
        assert_eq!(phase, AttemptCancelPhase::PayloadPreparationInFlight);
        s.set_pam_abort_hook(Some(Arc::new(move || {
            pam_log.lock().unwrap().push("pam");
        })))
        .unwrap();

        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(*hook_probe.lock().unwrap(), vec!["worker", "pam"]);
        assert_eq!(
            s.set_pam_abort_hook(None),
            Err(AttemptCancelError::Terminal)
        );
        s.confirm_recovery(RecoveryOutcome::Completed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }

    #[test]
    fn active_effect_blocks_silent_recovery_completed_when_followup_op_has_no_effect() {
        let s = state();
        s.begin_operation(10).unwrap();
        s.complete_operation(10, true).unwrap();
        s.begin_spawn(11).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        let phase = s.complete_spawn(11, false, None).unwrap();
        assert_eq!(phase, AttemptCancelPhase::RecoveryInFlight);
        s.confirm_recovery(RecoveryOutcome::Completed).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }

    #[test]
    fn cancel_during_spawn_invokes_worker_abort_on_complete_spawn() {
        let s = state();
        s.begin_operation(1).unwrap();
        s.complete_operation(1, true).unwrap();
        s.begin_spawn(2).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&aborted);
        let phase = s
            .complete_spawn(
                2,
                true,
                Some(Arc::new(move || {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                })),
            )
            .unwrap();
        assert_eq!(phase, AttemptCancelPhase::RecoveryInFlight);
        assert!(aborted.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn commit_authorized_blocks_cancel_and_indeterminate_is_absorbing() {
        let s = state();
        s.begin_operation(1).unwrap();
        s.complete_operation(1, true).unwrap();
        s.begin_spawn(2).unwrap();
        s.complete_spawn(2, true, None).unwrap();
        s.begin_commit().unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::RejectedCommitted);
        s.complete_commit().unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::Committed);

        let indet = state();
        indet.begin_operation(99).unwrap();
        indet.fail_operation_indeterminate(99).unwrap();
        assert_eq!(indet.phase(), AttemptCancelPhase::RecoveryIndeterminate);
        assert_eq!(indet.begin_commit(), Err(AttemptCancelError::Terminal));
        assert_eq!(
            indet.request_cancel(),
            CancellationRequest::RejectedTerminal
        );
    }

    #[test]
    fn active_attempt_registry_rejects_duplicate_and_cleans_up_on_drop() {
        let reg = Arc::new(ActiveAttemptRegistry::default());
        let binding = crate::LoginRequestBinding {
            connection_id: "conn-1".into(),
            connection_epoch: 1,
            request_id: 5,
            seat: "seat0".into(),
        };
        let (_s1, h1) = AttemptCancelState::new(AttemptCancelIdentity::new(5, 10).unwrap());
        let (_s2, h2) = AttemptCancelState::new(AttemptCancelIdentity::new(5, 11).unwrap());
        let guard = reg.register(&binding, h1).unwrap();
        assert_eq!(
            reg.register(&binding, h2.clone()).err(),
            Some(SessionError::WorkerProtocolFailed)
        );
        assert_eq!(reg.cancel(&binding), CancellationRequest::Accepted);
        assert_eq!(reg.cancel(&binding), CancellationRequest::AlreadyRequested);
        drop(guard);
        assert_eq!(reg.cancel(&binding), CancellationRequest::RejectedTerminal);
        let guard2 = reg.register(&binding, h2).unwrap();
        drop(guard2);
    }
    #[test]
    fn executable_capability_is_closed_on_cancel_after_install() {
        use std::os::fd::{AsRawFd, OwnedFd};
        let s = state();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        let raw = fd.as_raw_fd();
        s.begin_operation(71).unwrap();
        s.complete_executable_capture(71, fd, [1; 32]).unwrap();
        assert_eq!(s.begin_commit(), Err(AttemptCancelError::InvalidTransition));
        assert_eq!(
            s.begin_operation(72),
            Err(AttemptCancelError::InvalidTransition)
        );
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
        assert_eq!(s.ensure_pre_admission(), Err(AttemptCancelError::Terminal));
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }

    #[test]
    fn cancelled_inflight_capture_drops_fd_before_completion() {
        use std::os::fd::{AsRawFd, OwnedFd};
        let s = state();
        s.begin_operation(81).unwrap();
        assert_eq!(s.request_cancel(), CancellationRequest::Accepted);
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        let raw = fd.as_raw_fd();
        assert_eq!(
            s.complete_executable_capture(81, fd, [2; 32]),
            Err(AttemptCancelError::Terminal)
        );
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryCompleted);
    }

    #[test]
    fn executable_capture_rejects_wrong_operation_without_consuming_owner() {
        use std::os::fd::{AsRawFd, OwnedFd};
        let s = state();
        s.begin_operation(91).unwrap();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        let raw = fd.as_raw_fd();
        assert_eq!(
            s.complete_executable_capture(92, fd, [3; 32]),
            Err(AttemptCancelError::IdentityMismatch)
        );
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
        s.fail_operation_indeterminate(91).unwrap();
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryIndeterminate);
    }
    #[test]
    fn failed_preparation_drops_installed_capability() {
        use std::os::fd::{AsRawFd, OwnedFd};
        let s = state();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        let raw = fd.as_raw_fd();
        s.begin_operation(101).unwrap();
        s.complete_executable_capture(101, fd, [4; 32]).unwrap();
        s.fail_without_cancel(RecoveryOutcome::Completed).unwrap();
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
        assert_eq!(s.phase(), AttemptCancelPhase::RecoveryFailed);
    }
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

}
