use super::active_persistence_fixture::*;
use super::active_persistence_ipc::*;
use super::failpoint::*;
use super::*;
use crate::{LoginSecret, SessionError, WorkerSessionLauncher};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn run_active_persistence_case(inject_eio: bool) {
    let root = tempdir().unwrap();
    let records_dir = root.path().join("records");
    let ledger =
        PersistentRecoveryLedger::open(root.path().join("ledger"), root.path().join("ledger.lock"))
            .unwrap();
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&records_dir, root.path().join("admission.lock")).unwrap(),
    ));
    let controller = store.lock().unwrap().arm_persistence_failpoint_for_test(
        PreCommitFailpointTarget {
            seat: "seat0".into(),
            expected_seat_generation: 2,
            expected_admission_attempt_id: 1,
            expected_lifecycle_id: None,
            target_stage: "preparing_launch",
            target_sequence: 4,
        },
        Duration::from_secs(5),
    );
    let socket_path = root.path().join("pre-request.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let worker_script = create_worker_wrapper_script(root.path());
    let launcher = Arc::new(
        WorkerSessionLauncher::new_persistent_with_precommit_store_for_test(
            worker_script,
            PathBuf::from("/fixture/session-child"),
            PathBuf::from("/fixture/session-probe"),
            Duration::from_secs(5),
            vec![
                (
                    PRE_REQUEST_SOCKET_ENV.into(),
                    socket_path.to_string_lossy().into_owned(),
                ),
                (PRE_REQUEST_WORKER_ENV.into(), "1".into()),
            ],
            ledger,
            Arc::clone(&store),
        )
        .unwrap(),
    );

    let (launch_tx, launch_rx) = mpsc::channel();
    let launcher_clone = Arc::clone(&launcher);
    thread::spawn(move || {
        let res = launcher_clone.begin_login_with_conversation(
            login_request("seat0", 1),
            LoginSecret::new("fixture-secret".into()),
            &DummyBackendFactory,
            None,
        );
        let _ = launch_tx.send(res);
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut guard = PreRequestWorkerCleanupGuard {
        pid: None,
        barrier: None,
        stdin_fd: None,
    };
    let barrier_stream = accept_with_deadline(&listener, deadline).unwrap();
    let (worker_pid, stdin_fd) = recv_pre_request_and_fd(&barrier_stream, deadline).unwrap();
    let pidfd = pidfd_open(worker_pid).unwrap();
    guard.pid = Some((worker_pid, pidfd));
    guard.barrier = Some(barrier_stream);
    guard.stdin_fd = Some(stdin_fd);

    let hit = controller.wait_hit(Duration::from_secs(5)).unwrap();
    assert_eq!(hit.record.stage, "preparing_launch");
    assert_eq!(hit.record.sequence, 4);
    assert_eq!(hit.record.worker_pid, Some(worker_pid));
    assert_eq!(hit.record.worker_starttime, proc_starttime(worker_pid));
    assert!(hit.record.worker_executable.is_some());
    assert_eq!(
        hit.record.channel_worker_id.as_deref(),
        Some(hit.record.lifecycle_id.as_str())
    );

    let disk_before: PreCommitRuntimeRecord =
        serde_json::from_slice(&std::fs::read(&hit.record_path).unwrap()).unwrap();
    assert_eq!(disk_before.stage, "authenticated");
    assert_eq!(disk_before.sequence, 3);
    assert_eq!(disk_before.worker_pid, Some(worker_pid));
    assert_eq!(disk_before.worker_starttime, hit.record.worker_starttime);

    let raw_stdin = guard.stdin_fd.as_ref().unwrap().as_raw_fd();
    assert_eq!(
        poll_fd(raw_stdin, libc::POLLIN | libc::POLLHUP, Duration::ZERO).unwrap(),
        0
    );

    if inject_eio {
        controller
            .decide(PreCommitFailpointDisposition::InjectEio)
            .unwrap();
        let res = launch_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(res, Err(SessionError::PersistentRecoveryUnavailable));

        let stdin_fd = guard.stdin_fd.take().unwrap();
        let bytes =
            read_pipe_to_eof_with_deadline(&stdin_fd, Instant::now() + Duration::from_secs(3))
                .unwrap();
        assert!(
            bytes.is_empty(),
            "worker pipe must reach EOF with zero bytes"
        );
        let revents = poll_fd(
            stdin_fd.as_raw_fd(),
            libc::POLLIN | libc::POLLHUP,
            Duration::from_millis(50),
        )
        .unwrap();
        assert_ne!(revents & libc::POLLHUP, 0);
        assert_eq!(revents & libc::POLLIN, 0);

        let barrier_eof = read_line_with_deadline(
            guard.barrier.as_ref().unwrap(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(
            barrier_eof.is_empty(),
            "worker barrier must close without progress"
        );

        let (_, pidfd) = guard.pid.take().unwrap();
        wait_pidfd_terminal(&pidfd, Instant::now() + Duration::from_secs(3)).unwrap();
        assert!(
            !PathBuf::from(format!("/proc/{worker_pid}")).exists(),
            "worker must be reaped"
        );

        assert_eq!(launcher.seat_generation("seat0"), Some(2));
        assert_eq!(std::fs::read_dir(&records_dir).unwrap().count(), 0);
        assert!(store.lock().unwrap().records.is_empty());

        let (tx2, rx2) = mpsc::channel();
        let launcher2 = Arc::clone(&launcher);
        thread::spawn(move || {
            let _ = tx2.send(launcher2.begin_login_with_conversation(
                login_request("seat0", 2),
                LoginSecret::new("fixture-secret".into()),
                &DummyBackendFactory,
                None,
            ));
        });
        let d2 = Instant::now() + Duration::from_secs(5);
        let mut b2 = accept_with_deadline(&listener, d2).unwrap();
        let (pid2, fd2) = recv_pre_request_and_fd(&b2, d2).unwrap();
        let pidfd2 = pidfd_open(pid2).unwrap();
        drop(fd2);
        b2.write_all(b"1").unwrap();
        let line2 = read_line_with_deadline(&b2, d2).unwrap();
        assert!(line2.contains("seat=seat0 seat_generation=3"));
        assert_eq!(
            rx2.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(SessionError::AuthenticationFailed)
        );
        wait_pidfd_terminal(&pidfd2, d2).unwrap();
    } else {
        controller
            .decide(PreCommitFailpointDisposition::Proceed)
            .unwrap();
        let revents = poll_fd(raw_stdin, libc::POLLIN, Duration::from_secs(2)).unwrap();
        assert_ne!(
            revents & libc::POLLIN,
            0,
            "request bytes must be written to worker pipe"
        );

        let disk_after: PreCommitRuntimeRecord =
            serde_json::from_slice(&std::fs::read(&hit.record_path).unwrap()).unwrap();
        assert_eq!(disk_after.stage, "preparing_launch");
        assert_eq!(disk_after.sequence, 4);

        guard.stdin_fd.take();
        guard.barrier.as_mut().unwrap().write_all(b"1").unwrap();
        let received = read_line_with_deadline(
            guard.barrier.as_ref().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(received.contains(&format!(
            "received worker_id={} transaction_id={} attempt_id=1 lifecycle_id={} seat=seat0 seat_generation=2 stage=reserved",
            hit.record.lifecycle_id, hit.record.transaction_id, hit.record.lifecycle_id
        )));
        let res = launch_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(res, Err(SessionError::AuthenticationFailed));
        let (_, pidfd) = guard.pid.take().unwrap();
        wait_pidfd_terminal(&pidfd, Instant::now() + Duration::from_secs(3)).unwrap();
        assert_eq!(launcher.seat_generation("seat0"), Some(2));
        assert_eq!(std::fs::read_dir(&records_dir).unwrap().count(), 0);
    }
    launcher.shutdown_sessions();
}

#[test]
fn pre_request_worker_fixture_entrypoint() {
    if std::env::var_os(PRE_REQUEST_WORKER_ENV).is_some() {
        run_pre_request_worker_entrypoint();
    }
}

#[test]
fn r_v1313_1_active_persistence_eio_blocks_worker_request() {
    run_active_persistence_case(true);
}

#[test]
fn r_v1313_2_active_persistence_proceed_sends_worker_request() {
    run_active_persistence_case(false);
}
