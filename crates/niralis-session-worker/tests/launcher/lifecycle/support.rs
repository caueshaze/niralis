use std::path::PathBuf;
use std::time::Duration;

use niralis_protocol::{SessionInfo, SessionKind};
use niralis_session::{
    SessionError, SessionExecPlan, SessionRequest, StartedSession, WorkerSecret,
    WorkerSessionLauncher,
};

fn request() -> SessionRequest {
    SessionRequest {
        username: "test".to_owned(),
        session: SessionInfo {
            id: "niri".to_owned(),
            name: "Niri".to_owned(),
            kind: SessionKind::Wayland,
        },
    }
}

fn plan() -> SessionExecPlan {
    SessionExecPlan::traditional(
        b"/source.desktop".to_vec(),
        b"/bin/true".to_vec(),
        vec![b"true".to_vec()],
    )
}

fn launcher_for(bin: &str) -> WorkerSessionLauncher {
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(bin),
        PathBuf::from("/usr/libexec/niralis-session-child"),
        PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_millis(200),
        Vec::new(),
    )
    .expect("launcher should build");
    launcher.use_supervisor_test_fixture_for_test();
    launcher
}

fn launcher_with_worker_barrier(bin: &str) -> (WorkerSessionLauncher, tempfile::TempDir, std::thread::JoinHandle<()>) {
    let barrier = tempfile::tempdir().unwrap();
    let release = barrier.path().join("release");
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(bin), PathBuf::from("/usr/libexec/niralis-session-child"),
        PathBuf::from("/usr/libexec/niralis-session-probe"), Duration::from_secs(2),
        vec![("NIRALIS_TEST_WORKER_RELEASE".into(), release.to_string_lossy().into_owned())],
    ).unwrap();
    launcher.use_supervisor_test_fixture_for_test();
    let records = launcher.fixture_admission_directory_for_test().unwrap();
    let join = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(entries) = std::fs::read_dir(&records) {
                for entry in entries.flatten() {
                    if let Ok(bytes) = std::fs::read(entry.path()) {
                        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            if value["worker_pid"].as_u64().is_some() && value["worker_starttime"].as_u64().is_some() && value["worker_executable"].is_array() {
                                std::fs::write(&release, b"release").unwrap();
                                return;
                            }
                        }
                    }
                }
            }
            assert!(std::time::Instant::now() < deadline, "precommit identity was not persisted");
            std::thread::yield_now();
        }
    });
    (launcher, barrier, join)
}

fn controlled_launcher(bin: &str) -> WorkerSessionLauncher {
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(bin),
        PathBuf::from("/usr/libexec/niralis-session-child"),
        PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_secs(2),
        Vec::new(),
    )
    .expect("controlled launcher should build");
    launcher.use_supervisor_test_fixture_for_test();
    launcher.use_inherited_supervisor_control_for_test();
    launcher
}

fn require_af_unix_test_environment() -> bool {
    match niralis_session_worker::probe_af_unix_environment_support() {
        niralis_session_worker::AfUnixEnvironmentProbe::Supported => true,
        niralis_session_worker::AfUnixEnvironmentProbe::DeniedByEnvironment { operation, errno } => {
            eprintln!("skipping inherited-control test: AF_UNIX {operation} denied by environment (errno={errno})");
            false
        }
        niralis_session_worker::AfUnixEnvironmentProbe::UnexpectedFailure { operation, errno } => {
            panic!("AF_UNIX probe failed unexpectedly: operation={operation} errno={errno}");
        }
    }
}

fn controlled_launcher_real_socketpair(bin: &str) -> WorkerSessionLauncher {
    let mut launcher = WorkerSessionLauncher::new(
        PathBuf::from(bin),
        PathBuf::from("/usr/libexec/niralis-session-child"),
        PathBuf::from("/usr/libexec/niralis-session-probe"),
        Duration::from_secs(2),
        Vec::new(),
    )
    .expect("controlled launcher should build");
    launcher.use_supervisor_test_fixture_for_test();
    launcher.use_inherited_supervisor_control_for_test();
    launcher
}

#[test]
fn worker_launcher_returns_started_session() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_niralis-session-worker"));
    let started = launcher
        .start_prepared_session_for_test(request())
        .expect("worker launcher should succeed");
    assert_eq!(
        started,
        StartedSession {
            username: "test".to_owned(),
            session: SessionInfo {
                id: "niri".to_owned(),
                name: "Niri".to_owned(),
                kind: SessionKind::Wayland,
            },
        }
    );
}

#[test]
fn started_without_registered_payload_scope_is_rejected() {
    let launcher = launcher_for(env!("CARGO_BIN_EXE_fixture-started-then-hang"));
    assert_eq!(
        launcher.start_prepared_session_for_test(request()),
        Err(SessionError::WorkerProtocolFailed)
    );
}

#[test]
fn concurrent_af_unix_probes_do_not_share_a_socket_path() {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(32));
    let threads: Vec<_> = (0..32).map(|_| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            niralis_session_worker::probe_af_unix_environment_support()
        })
    }).collect();
    for thread in threads {
        let outcome = thread.join().unwrap();
        assert!(!matches!(outcome, niralis_session_worker::AfUnixEnvironmentProbe::UnexpectedFailure { operation: "bind", errno: libc::EADDRINUSE }), "{outcome:?}");
    }
}
