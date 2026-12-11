//! I1.C: arbiter reservation + PreparedVerifiedExecutable handed to the launcher.
//! Strict fixture capture (lease, ACL, mount, fs-verity) on the workspace Btrfs;
//! the launcher transfer gate is opened only by its own fixture opt-in.
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use niralis_discovery::{
    DesktopSessionDirectory, LaunchModeSelector, SessionCatalog, SessionDiscoveryConfig,
    SessionSourceTrustPolicy,
};
use niralis_protocol::NiralisResponse;
use niralis_session::{
    AttemptCancelPhase, PersistentSupervisorFixtureOptions, SupervisorFixtureBoundaryMode,
    WorkerSessionLauncher,
};

use super::profile_support::{binding_from, test_authority};
use super::support::StubUserDirectory;
use crate::config::Config;
use crate::handler::login::handle_login_with_mode_and_binding;
use crate::handler::DaemonHandler;
use crate::login_backend::PamWorkerLoginBackend;
use crate::profile_supervisor::ProfileSupervisorCoordinator;

#[repr(C)]
struct VerityArg {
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

fn target_debug() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("target/debug")
}

struct Env {
    root: tempfile::TempDir,
    catalog: SessionCatalog,
    public_id: String,
    exe: PathBuf,
}

fn strict_env() -> Env {
    let root = tempfile::Builder::new()
        .prefix("i1c-handoff-")
        .tempdir_in(target_debug())
        .unwrap();
    let dir = root.path();
    let exe = dir.join("compositor");
    std::fs::copy("/bin/sleep", &exe).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let arg = VerityArg {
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
    {
        let file = std::fs::File::open(&exe).unwrap();
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), 0x4080_6685 as libc::c_ulong, &arg) };
        assert_eq!(rc, 0, "fs-verity: {}", std::io::Error::last_os_error());
    }
    let desktop = dir.join("desktop");
    std::fs::write(&desktop, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&desktop, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        dir.join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=desktop --desktop\n",
    )
    .unwrap();
    let exe_json = serde_json::to_string(exe.to_str().unwrap()).unwrap();
    let profile = dir.join("niri-profile.json");
    std::fs::write(
        &profile,
        format!(
            r#"{{"version":1,"id":"niri-direct","executable":{exe_json},"argv":[{exe_json},"5"]}}"#
        ),
    )
    .unwrap();
    let config = SessionDiscoveryConfig {
        wayland_dirs: vec![dir.to_owned()],
        include_x11: false,
        x11_dirs: vec![],
        exec_search_path: vec![dir.to_owned()],
        source_trust: SessionSourceTrustPolicy::Permissive,
    };
    let mut catalog = DesktopSessionDirectory::new(config).load_catalog().unwrap();
    let session = catalog.entries()[0].session_id;
    let public_id = catalog.entries()[0].session.id.clone();
    catalog
        .register_trusted_profile_with_strict_fixture(session, &profile, dir)
        .expect("strict RootOwned-style registration");
    Env {
        root,
        catalog,
        public_id,
        exe,
    }
}

fn launcher(env: &Env, mutate: impl FnOnce(&mut WorkerSessionLauncher)) -> WorkerSessionLauncher {
    let t = target_debug();
    let mut launcher =
        WorkerSessionLauncher::new_profile_arbiter_fixture(PersistentSupervisorFixtureOptions {
            worker_path: t.join("fixture-full-worker"),
            session_child_path: PathBuf::from("/bin/true"),
            session_probe_path: t.join("niralis-session-probe"),
            timeout: Duration::from_secs(10),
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
            recovery_dir: env.root.path().join("recovery"),
            recovery_lock: env.root.path().join("recovery.lock"),
            mode: SupervisorFixtureBoundaryMode::AlreadyEmpty,
        })
        .unwrap();
    launcher.enable_fixture_direct_probe_capability();
    launcher.set_fixture_capability_owner_path(t.join("fixture-capability-owner"));
    mutate(&mut launcher);
    launcher.seal_legacy_profile_admission().unwrap();
    launcher
}

fn run(
    env: &Env,
    launcher: &WorkerSessionLauncher,
    transfer: bool,
    mut after_begin: impl FnMut(&niralis_session::AttemptCancelState),
) -> (NiralisResponse, niralis_session::AttemptCancelState) {
    let exe = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN").expect("fixture binary path");
    let child =
        niralis_session::profile_supervisor_candidate::prestart_fixture(Path::new(&exe)).unwrap();
    let coordinator = if transfer {
        ProfileSupervisorCoordinator::from_transfer_arbiter_fixture(child)
    } else {
        ProfileSupervisorCoordinator::from_integrated_arbiter_fixture(child)
    };
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        PamWorkerLoginBackend::new(launcher.clone(), "niralis".into()),
        StubUserDirectory::default(),
        env.catalog.clone(),
        coordinator,
    );
    let authority = test_authority();
    let binding = binding_from(&authority);
    let state = crate::handler::transactions::begin(&handler.transactions, &binding).unwrap();
    after_begin(&state);
    let response = handle_login_with_mode_and_binding(
        &handler,
        "fixture".into(),
        "pw".into(),
        env.public_id.clone(),
        LaunchModeSelector::TrustedProfile {
            profile_id: "niri-direct".into(),
        },
        Some(binding),
        None,
    );
    (response, state)
}

#[test]
fn real_selection_bound_to_plan_reaches_launcher_and_probe_with_single_reservation() {
    let env = strict_env();
    let launcher = launcher(&env, |_| {});
    let (response, state) = run(&env, &launcher, true, |_| {});
    assert!(
        matches!(response, NiralisResponse::LoginOk { .. }),
        "{response:?}"
    );
    assert_eq!(state.phase(), AttemptCancelPhase::Committed);
    assert_eq!(
        state.request_cancel(),
        niralis_session::CancellationRequest::RejectedCommitted
    );
    // One reservation only: the seat is held by the running session, and the
    // arbiter did not create a second admission for the launcher.
    assert!(!launcher.fixture_reserve_traditional("seat0", "second-authority"));
    assert!(env.exe.exists());
}

#[cfg(test)]
#[path = "profile_handoff_transfer_rollback_tests.rs"]
mod profile_handoff_transfer_rollback_tests;

#[cfg(test)]
#[path = "profile_handoff_transfer_successive_tests.rs"]
mod profile_handoff_transfer_successive_tests;
