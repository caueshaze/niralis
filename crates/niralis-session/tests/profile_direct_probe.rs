use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use niralis_discovery::verified_executable::VerifiedExecutable;
use niralis_protocol::{SessionInfo, SessionKind};
use niralis_session::{
    next_cancel_operation_id, AttemptCancelIdentity, AttemptCancelPhase, AttemptCancelState,
    LoginRequestBinding, PersistentSupervisorFixtureOptions, SerializedFileIdentity, SessionError,
    SessionExecPlan, SessionExecPlanMode, SessionPlanDigestAlgorithm, SessionRequest,
    SupervisorFixtureBoundaryMode, TrustedProfileExecContract, WorkerSecret, WorkerSessionLauncher,
    TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
};

#[repr(C)]
struct FsVerityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    reserved1: u32,
    sig_ptr: u64,
    reserved2: [u64; 11],
}

const FS_IOC_ENABLE_VERITY: libc::c_ulong = 0x4080_6685;

fn workspace_target_debug() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("target")
        .join("debug")
}

fn create_verity_sleep_executable(dir: &Path) -> (PathBuf, OwnedFd, [u8; 32], u64, u64) {
    let exe_path = dir.join("verity-sleep");
    std::fs::copy("/bin/sleep", &exe_path).expect("copy /bin/sleep to btrfs target dir");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let file = std::fs::File::open(&exe_path).expect("open verity-sleep");
    let arg = FsVerityEnableArg {
        version: 1,
        hash_algorithm: 1,
        block_size: 4096,
        salt_size: 0,
        salt_ptr: 0,
        sig_size: 0,
        reserved1: 0,
        sig_ptr: 0,
        reserved2: [0; 11],
    };
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_ENABLE_VERITY, &arg) };
    assert_eq!(
        rc,
        0,
        "FS_IOC_ENABLE_VERITY failed: {}",
        std::io::Error::last_os_error()
    );
    let verified = VerifiedExecutable::measure(file).expect("measure fs-verity ELF");
    let digest = *verified.verity_digest();
    let reopened = verified.into_file();
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    assert_eq!(unsafe { libc::fstat(reopened.as_raw_fd(), &mut st) }, 0);
    (exe_path, reopened.into(), digest, st.st_dev, st.st_ino)
}

fn build_profile_request(
    exe_path: &Path,
    dev: u64,
    ino: u64,
) -> (SessionRequest, SessionExecPlan, LoginRequestBinding) {
    let conn = LoginRequestBinding {
        connection_id: "conn-direct-probe".into(),
        connection_epoch: 1,
        request_id: 1,
        seat: "seat0".into(),
    };
    let file_id = |inode, size| SerializedFileIdentity {
        device: dev,
        inode,
        size,
        modified_ns: Some(1),
    };
    let exe_bytes = exe_path.to_str().unwrap().as_bytes().to_vec();
    let plan = SessionExecPlan::trusted_profile(
        b"/usr/share/wayland-sessions/niri.desktop".to_vec(),
        TrustedProfileExecContract {
            contract_version: TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
            authority_id: 1,
            catalog_generation: 1,
            session_id: 1,
            desktop_entry_identity: file_id(10, 128),
            desktop_entry_digest: [0x11; 32],
            profile_id: "niri-direct".into(),
            profile_version: 1,
            digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
            profile_path: b"/etc/niralis/profiles/niri.json".to_vec(),
            profile_identity: file_id(20, 256),
            profile_digest: [0x22; 32],
            executable: exe_bytes.clone(),
            executable_identity: file_id(ino, 4096),
            executable_digest: [0x33; 32],
            argv: vec![exe_bytes, b"5".to_vec()],
            request_binding: conn.clone(),
            request_attempt_id: 1,
            pre_admission_seat_generation: 1,
            transaction: None,
        },
    );
    let req = SessionRequest {
        username: "fixture-user".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    (req, plan, conn)
}

fn setup_launcher(root: &Path, allow_direct_probe: bool) -> WorkerSessionLauncher {
    let target_debug = workspace_target_debug();
    let mut launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: target_debug.join("fixture-full-worker"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: target_debug.join("niralis-session-probe"),
            timeout: Duration::from_secs(5),
            worker_environment: vec![
                (
                    "NIRALIS_FULL_WORKER_FIXTURE_MODE".into(),
                    "profile-probe".into(),
                ),
                (
                    "NIRALIS_I1C_FIXTURE_ALLOW_PROBE_CAPABILITY".into(),
                    "1".into(),
                ),
            ],
            recovery_dir: root.join("recovery"),
            recovery_lock: root.join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .expect("create profile arbiter fixture launcher");
    if allow_direct_probe {
        launcher.enable_fixture_direct_probe_capability();
    }
    launcher
}

fn install_captured_executable(fd: OwnedFd, digest: [u8; 32]) -> AttemptCancelState {
    let id = AttemptCancelIdentity::new(1, 1).unwrap();
    let (cancel, _) = AttemptCancelState::new(id);
    let op = next_cancel_operation_id();
    cancel.begin_operation(op).unwrap();
    cancel.complete_executable_capture(op, fd, digest).unwrap();
    cancel
}

include!("profile_direct_probe/base.rs");
include!("profile_direct_probe/window.rs");
include!("profile_direct_probe/death.rs");
include!("profile_direct_probe/identity.rs");
