#[cfg(test)]
mod direct_probe_tests {
    use super::*;

    #[test]
    fn listener_is_consumed_before_transfer_and_cannot_be_reused() {
        use std::os::linux::net::SocketAddrExt;
        let mut endpoint = DirectProbeListener::bind([3; 32]).unwrap();
        let address = std::os::unix::net::SocketAddr::from_abstract_name(endpoint.name.as_bytes()).unwrap();
        let _peer = UnixStream::connect_addr(&address).unwrap();
        let id = crate::AttemptCancelIdentity::new(12, 34).unwrap();
        let (state, _) = crate::AttemptCancelState::new(id);
        let accepted = endpoint.wait_exact(std::process::id(), unsafe { libc::geteuid() }, Instant::now() + Duration::from_secs(2), &state).unwrap();
        assert!(UnixStream::connect_addr(&address).is_err());
        assert!(endpoint.wait_exact(std::process::id(), unsafe { libc::geteuid() }, Instant::now() + Duration::from_secs(2), &state).is_err());
        drop(accepted);
    }

    #[test]
    fn cancelled_listener_is_closed_without_accepting() {
        use std::os::linux::net::SocketAddrExt;
        let mut endpoint = DirectProbeListener::bind([3; 32]).unwrap();
        let address = std::os::unix::net::SocketAddr::from_abstract_name(endpoint.name.as_bytes()).unwrap();
        let id = crate::AttemptCancelIdentity::new(12, 34).unwrap();
        let (state, _) = crate::AttemptCancelState::new(id);
        state.request_cancel();
        assert!(endpoint.wait_exact(std::process::id(), unsafe { libc::geteuid() }, Instant::now() + Duration::from_secs(2), &state).is_err());
        assert!(UnixStream::connect_addr(&address).is_err());
    }
    fn pending_executable() -> crate::AttemptCancelState {
        let id = crate::AttemptCancelIdentity::new(12, 34).unwrap();
        let (state, _) = crate::AttemptCancelState::new(id);
        state.begin_operation(101).unwrap();
        let fd: std::os::fd::OwnedFd = tempfile::tempfile().unwrap().into();
        state.complete_executable_capture(101, fd, [9; 32]).unwrap();
        state.begin_reservation_with_executable(102).unwrap();
        state.complete_operation(102, true).unwrap();
        state.begin_spawn(103).unwrap();
        state.complete_spawn(103, true, Some(std::sync::Arc::new(|| {}))).unwrap();
        state
    }

    #[test]
    fn pidfd_liveness_refuses_missing_and_exited_processes() {
        assert!(LiveProbePidfd::open(0).is_err());
        let live = LiveProbePidfd::open(std::process::id()).unwrap();
        assert!(live.require_live().is_ok());
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pinned = LiveProbePidfd::open(child.id()).unwrap();
        assert!(pinned.require_live().is_ok());
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(pinned.require_live().is_err());
    }

    #[test]
    fn no_operational_scope_witness_can_be_created_yet() {
        assert!(require_live_scope_transfer_authorization().is_err());
    }

    #[test]
    fn direct_stream_confirms_exact_binding_but_keeps_disposal_indeterminate() {
        let state = pending_executable();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let fd = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            let confirmation = serde_json::json!({"version":7,"binding":vec![3; 32],"verity_measure":vec![9; 32],"probe_pid":pid});
            crate::confirmation_pipe::ConfirmationWriter::receive(&receiver, &[3;32]).unwrap().confirm(&serde_json::to_vec(&confirmation).unwrap()).unwrap();
            drop(fd);
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_ok());
        peer.join().unwrap();
        assert!(state.remote_executable_unconfirmed());
        // Direct-probe transfers keep remote ownership indeterminate even after
        // local confirmation and closing our own descriptor.
        assert!(state.authorize_commit().is_err());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn failed_direct_send_is_indeterminate_and_never_retried() {
        let state = pending_executable();
        let (sender, receiver) = UnixStream::pair().unwrap();
        drop(receiver);
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], 1, Instant::now() + Duration::from_secs(1)).is_err());
        assert!(state.remote_executable_unconfirmed());
        let (retry, _receiver) = UnixStream::pair().unwrap();
        assert!(state.send_executable_to_probe(state.identity(), &retry, &[3; 32]).is_err());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn wrong_confirmation_keeps_remote_ownership_unconfirmed() {
        let state = pending_executable();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let fd = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            let bad = serde_json::json!({"version":7,"binding":vec![4; 32],"verity_measure":vec![9; 32],"probe_pid":pid});
            crate::confirmation_pipe::ConfirmationWriter::receive(&receiver, &[3;32]).unwrap().confirm(&serde_json::to_vec(&bad).unwrap()).unwrap();
            drop(fd);
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_err());
        peer.join().unwrap();
        assert!(state.remote_executable_unconfirmed());
    }

    #[test]
    fn failed_confirmation_closes_sender_socket_and_retains_uncertain_ownership() {
        use std::io::Read;
        let state = pending_executable();
        let (sender, receiver) = UnixStream::pair().unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let pid = std::process::id();
        let peer = std::thread::spawn(move || {
            let received = crate::capability_transport::receive(&receiver, &[3; 32]).unwrap();
            crate::confirmation_pipe::ConfirmationWriter::receive(&receiver, &[3;32]).unwrap().confirm(b"invalid confirmation").unwrap();
            let mut byte = [0u8; 1];
            let sender_closed = (&receiver).read(&mut byte).unwrap() == 0;
            drop(received);
            sender_closed
        });
        assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3; 32], pid, Instant::now() + Duration::from_secs(2)).is_err());
        assert!(peer.join().unwrap());
        assert!(state.remote_executable_unconfirmed());
        assert_eq!(state.request_cancel(), crate::CancellationRequest::Accepted);
        assert!(state.confirm_recovery(crate::RecoveryOutcome::Completed).is_err());
    }

    #[test]
    fn direct_confirmation_rejects_wrong_version_measure_pid_and_truncation() {
        let pid = std::process::id();
        let cases = [
            serde_json::json!({"version":6,"binding":vec![3;32],"verity_measure":vec![9;32],"probe_pid":pid}).to_string(),
            serde_json::json!({"version":7,"binding":vec![3;32],"verity_measure":vec![8;32],"probe_pid":pid}).to_string(),
            serde_json::json!({"version":7,"binding":vec![3;32],"verity_measure":vec![9;32],"probe_pid":pid + 1}).to_string(),
            "{\"version\":7".to_string(),
        ];
        for response in cases {
            let state = pending_executable();
            let (sender, receiver) = UnixStream::pair().unwrap();
            let peer = std::thread::spawn(move || {
                let fd = crate::capability_transport::receive(&receiver, &[3;32]).unwrap();
                crate::confirmation_pipe::ConfirmationWriter::receive(&receiver, &[3;32]).unwrap().confirm(response.as_bytes()).unwrap();
                drop(fd);
            });
            assert!(transfer_and_confirm_direct_probe(sender, DirectScopeTransferAuthorization(()), &state, &[3;32], pid, Instant::now() + Duration::from_secs(2)).is_err());
            peer.join().unwrap();
            assert!(state.remote_executable_unconfirmed());
        }
    }

    #[test]
    fn connected_socket_checks_kernel_peer_credentials() {
        let (a, _b) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let uid = unsafe { libc::geteuid() };
        assert!(verify_direct_peer(&a, pid, uid).is_ok());
        assert!(verify_direct_peer(&a, pid + 1, uid).is_err());
        assert!(verify_direct_peer(&a, pid, uid.wrapping_add(1)).is_err());
    }

    #[test]
    fn rejects_wrong_or_missing_peer_identity() {
        assert!(direct_peer_matches(42, 1000, 42, 1000));
        assert!(!direct_peer_matches(42, 1000, 43, 1000));
        assert!(!direct_peer_matches(42, 1000, 42, 1001));
        assert!(!direct_peer_matches(0, 1000, 0, 1000));
    }
}
