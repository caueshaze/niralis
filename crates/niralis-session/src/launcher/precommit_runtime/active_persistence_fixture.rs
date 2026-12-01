use super::active_persistence_ipc::*;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) const PRE_REQUEST_SOCKET_ENV: &str = "NIRALIS_TEST_PRE_REQUEST_SOCKET";
pub(super) const PRE_REQUEST_WORKER_ENV: &str = "NIRALIS_TEST_PRE_REQUEST_WORKER";

pub(super) struct PreRequestWorkerCleanupGuard {
    pub(super) pid: Option<(u32, OwnedFd)>,
    pub(super) barrier: Option<UnixStream>,
    pub(super) stdin_fd: Option<OwnedFd>,
}

impl Drop for PreRequestWorkerCleanupGuard {
    fn drop(&mut self) {
        self.stdin_fd.take();
        self.barrier.take();
        if let Some((_pid, pidfd)) = self.pid.take() {
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            let _ = wait_pidfd_terminal(&pidfd, Instant::now() + Duration::from_secs(3));
        }
    }
}

pub(super) fn create_worker_wrapper_script(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let script = dir.join("pre-request-worker.sh");
    let body = format!(
        "#!/bin/sh\nexec 4>&1 1>/dev/null\nexec \"{}\" --exact \"launcher::precommit_runtime::tests::active_persistence_tests::pre_request_worker_fixture_entrypoint\" --nocapture\n",
        exe.display()
    );
    fs::write(&script, body).expect("write worker wrapper");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod worker wrapper");
    script
}

pub(super) fn run_pre_request_worker_entrypoint() {
    let socket_path = std::env::var_os(PRE_REQUEST_SOCKET_ENV).expect("pre-request socket env");
    let mut stream = UnixStream::connect(socket_path).expect("connect pre-request socket");
    let header = format!("pre-request {}\n", std::process::id());
    send_pre_request_fd(&stream, header.as_bytes(), libc::STDIN_FILENO).expect("send stdin fd");
    if poll_fd(
        stream.as_raw_fd(),
        libc::POLLIN | libc::POLLHUP,
        Duration::from_secs(10),
    )
    .unwrap_or(0)
        & libc::POLLIN
        == 0
    {
        std::process::exit(1);
    }
    let mut release = [0u8; 1];
    if stream.read_exact(&mut release).is_err() {
        std::process::exit(1);
    }
    let envelope = crate::read_envelope::<crate::WorkerRequest, _>(&mut io::stdin().lock())
        .unwrap_or_else(|_| std::process::exit(1));
    if let crate::WorkerRequest::PamSession(req) = envelope.message {
        let _ = writeln!(
            stream,
            "received worker_id={} transaction_id={} attempt_id={} lifecycle_id={} seat={} seat_generation={} stage={}",
            req.worker_id,
            req.transaction.transaction_id,
            req.transaction.admission_attempt_id,
            req.transaction.lifecycle_id,
            req.transaction.seat,
            req.transaction.seat_generation,
            req.transaction.stage
        );
        let _ = stream.flush();
    }
    let mut stdout = File::from(unsafe { OwnedFd::from_raw_fd(4) });
    let _ = crate::write_envelope(&mut stdout, crate::WorkerResponse::AuthenticationFailed);
    let _ = stdout.flush();
    std::process::exit(1);
}

pub(super) struct DummyBackendFactory;

impl crate::LoginBackendFactory for DummyBackendFactory {
    fn create_unbound(&self) -> Result<Box<dyn crate::UnboundLoginBackend>, crate::SessionError> {
        unreachable!("worker handles PAM")
    }
}

pub(super) fn login_request(seat: &str, attempt_id: u64) -> crate::UnauthenticatedLoginRequest {
    crate::UnauthenticatedLoginRequest {
        expected_launch_mode: crate::SessionExecPlanMode::Traditional,
        username: "fixture-user".into(),
        session: niralis_protocol::SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: niralis_protocol::SessionKind::Wayland,
        },
        attempt_id,
        launch_plan: Some(crate::SessionExecPlan::traditional(
            b"/fixture/niri.desktop".to_vec(),
            b"/bin/true".to_vec(),
            vec![b"true".to_vec()],
        )),
        pam_service: Some("niralis".into()),
        connection: Some(crate::LoginRequestBinding {
            connection_id: format!("conn-{attempt_id}"),
            connection_epoch: attempt_id,
            request_id: 1,
            seat: seat.into(),
        }),
    }
}
