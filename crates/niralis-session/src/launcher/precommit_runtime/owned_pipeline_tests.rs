//! Kernel process/pipe/SCM_RIGHTS/fs-verity tests with a SYNTHETIC policy page.
//! These are not operational SELinux or RootOwned acceptance evidence.
use super::*;
use crate::launcher::seat_discovery::fixture_snapshot;
use crate::launcher::supervisor_loop::admission::{
    AdmissionRollbackLease, RecoveryAdmissionState, SeatRegistry,
};
use crate::launcher::supervisor_loop::owned_disposal::{
    persist_owned_rollback, transfer_owned_capture,
};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;

fn verity_fixture(root: &std::path::Path) -> std::path::PathBuf {
    let path = root.join("elf");
    std::fs::copy("/bin/true", &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    // Linux fsverity_enable_arg, 128 bytes, no salt or signature.
    let mut arg = [0u64; 16];
    arg[0] = 1 | (1u64 << 32);
    arg[1] = 4096;
    assert_eq!(
        unsafe { libc::ioctl(file.as_raw_fd(), 0x4080_6685u64, arg.as_ptr()) },
        0
    );
    niralis_discovery::verified_executable::VerifiedExecutable::measure(file).unwrap();
    path
}

#[test]
fn kernel_owned_pipeline_persists_proof_and_releases_durably_but_retains_on_policy_change() {
    let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("target/debug");
    for case in [
        "confirmed",
        "queued",
        "policy-change",
        "persist-eio",
        "committed-exec",
    ] {
        let changed = case == "policy-change";
        let queued = case == "queued";
        let committed = case == "committed-exec";
        let root = tempfile::tempdir_in(&target).unwrap();
        let path = verity_fixture(root.path());
        let mut registry = SeatRegistry::from_logind_snapshot(fixture_snapshot(":1.1", &["seat0"]));
        registry
            .finish_reconciliation("seat0", RecoveryAdmissionState::Clear)
            .unwrap();
        let mut lease = registry
            .reserve(
                "seat0",
                "owned-pipeline".into(),
                RecoveryAdmissionState::Clear,
                crate::launcher::CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        let scope = crate::profile_supervisor_candidate::AttemptBinding {
            seat: "seat0".into(),
            lifecycle: lease.lifecycle_id().into(),
            attempt: lease.attempt_id(),
            generation: lease.generation() - 1,
        };
        let mut store =
            PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock"))
                .unwrap();
        let fault = arm_owned_pipeline_fault(&mut store, &scope, case);
        let record = store
            .create_reserved_bound(
                &scope.lifecycle,
                scope.attempt,
                &scope.seat,
                lease.generation(),
                true,
                Some(scope.clone()),
            )
            .unwrap();
        let record = store
            .update_stage(
                record,
                "worker_attached",
                Some(&scope.lifecycle),
                Some(std::process::id()),
            )
            .unwrap();
        let store = std::sync::Arc::new(std::sync::Mutex::new(store));
        lease
            .attach_precommit_runtime(record, store.clone())
            .unwrap();
        let id = crate::AttemptCancelIdentity::new(9, scope.attempt).unwrap();
        let (state, _) = crate::AttemptCancelState::new(id);
        state.begin_operation(1).unwrap();
        state.complete_operation(1, true).unwrap();
        state.begin_spawn(2).unwrap();
        state.complete_spawn(2, true, None).unwrap();
        let binary = target.join("fixture-capability-owner");
        let mut owner = crate::i1c_owner::OwnedCapture::fixture_spawn(&binary, &path).unwrap();
        let rendezvous = owner.rendezvous(scope.attempt);
        let mut probe = std::process::Command::new(&binary)
            .arg(if queued {
                "queued"
            } else if committed {
                "exec"
            } else {
                "probe"
            })
            .arg(&rendezvous.address)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let transfer = transfer_owned_capture(&mut owner, &mut lease, &state, probe.id(), unsafe {
            libc::geteuid()
        });
        assert_eq!(transfer.is_err(), queued);
        assert!(state.remote_executable_unconfirmed());
        assert!(state.authorize_commit().is_err());
        if changed {
            owner.fixture_policy_changed();
        }
        if committed {
            // The existing linearization separates execution from cancellation.
            // Synthetic fixture commit is NOT operational exec authorization.
            state.begin_fixture_probe_commit().unwrap();
            use std::io::Write;
            probe.stdin.take().unwrap().write_all(&[1]).unwrap();
            assert!(probe.wait().unwrap().success());
            state.complete_fixture_probe_commit().unwrap();
        }
        let result = persist_owned_rollback(owner, &mut lease, &state);
        if let Some(fault) = fault {
            fault.join().unwrap();
        }
        let retained = changed || committed || case == "persist-eio";
        if retained {
            assert!(result.is_err());
            assert_eq!(state.remote_executable_unconfirmed(), !committed);
            assert!(registry
                .cancel(AdmissionRollbackLease::Reserved(lease))
                .is_err());
            assert!(store.lock().unwrap().records.contains_key(&scope.lifecycle));
            // Lifecycle Free alone is not admission Free: the reserved phase
            // must still reject a new lease after an unproved disposal.
            assert!(registry
                .reserve(
                    "seat0",
                    "blocked-next".into(),
                    RecoveryAdmissionState::Clear,
                    crate::launcher::CapturedPreviousVt { number: 1 }
                )
                .is_err());
            let _ = probe.kill();
        } else {
            result.unwrap();
            assert!(!state.remote_executable_unconfirmed());
            registry
                .cancel(AdmissionRollbackLease::Reserved(lease))
                .unwrap();
            assert!(registry.is_free("seat0"));
            assert!(store.lock().unwrap().records.is_empty());
        }
        probe.wait().unwrap();
        drop(store);
        let reopened =
            PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock"))
                .unwrap();
        assert_eq!(reopened.records.is_empty(), !retained);
        if retained {
            assert!(reopened.records[&scope.lifecycle].disposal_proof.is_none());
        }
    }
}

#[test]
fn owner_bootstrap_closes_inherited_capability_in_a_dedicated_process() {
    use std::os::unix::process::CommandExt;
    let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("target/debug/fixture-capability-owner");
    let file = tempfile::tempfile().unwrap();
    let raw = file.as_raw_fd();
    let mut command = std::process::Command::new(binary);
    command
        .arg("sanitize")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(raw, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert!(command.spawn().unwrap().wait().unwrap().success());
}

include!("owned_pipeline_fault.rs");
