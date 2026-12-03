use super::*;
use std::process::Command;
use tempfile::tempdir;

#[path = "active_persistence_fixture.rs"]
mod active_persistence_fixture;
#[path = "active_persistence_ipc.rs"]
mod active_persistence_ipc;
#[path = "active_persistence_tests.rs"]
mod active_persistence_tests;
#[path = "failpoint_tests.rs"]
mod failpoint_tests;
#[path = "secure_directory_tests.rs"]
mod secure_directory_tests;

#[test]
fn reserved_record_round_trips_and_removes_exact_file() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store.create_reserved("tx-1", 1, "seat0", 1).unwrap();
    let binding = store
        .update_stage(
            binding,
            "worker_attached",
            Some("tx-1"),
            Some(std::process::id()),
        )
        .unwrap();
    store.remove(&binding).unwrap();
    assert!(store.records.is_empty());
}

#[test]
fn startup_removes_previous_boot_without_signaling_current_process() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let mut binding = store.create_reserved("tx-1", 1, "seat0", 1).unwrap();
    binding.record.boot_id = "boot-old".into();
    store.commit(binding.record.clone()).unwrap();
    let summary = store.reconcile_startup(None);
    assert_eq!(summary.cleared, 1);
    assert!(store.records.is_empty());
}

#[test]
fn startup_quarantines_indeterminate_worker_identity() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store.create_reserved("tx-1", 1, "seat0", 1).unwrap();
    let binding = store
        .update_stage(
            binding,
            "worker_attached",
            Some("tx-1"),
            Some(std::process::id()),
        )
        .unwrap();
    let mut mutated = binding.record.clone();
    mutated.worker_starttime = Some(1);
    store.commit(mutated).unwrap();
    let summary = store.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(store.seat_startup_quarantined("seat0"));
}

#[test]
fn startup_reconciles_exact_orphan_worker() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let mut child = Command::new("sleep").arg("5").spawn().unwrap();
    let binding = store.create_reserved("tx-1", 1, "seat0", 1).unwrap();
    let _binding = store
        .update_stage(binding, "worker_attached", Some("tx-1"), Some(child.id()))
        .unwrap();
    let summary = store.reconcile_startup(None);
    let _ = child.wait();
    assert_eq!(summary.cleared, 1);
    assert!(store.records.is_empty());
}

#[test]
fn corrupt_record_quarantines_and_preserves_bytes_while_reconciling_valid_worker() {
    let root = tempdir().unwrap();
    let directory = root.path().join("records");
    let lock = root.path().join("lock");
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    let binding = store.create_reserved("valid", 1, "seat0", 1).unwrap();
    store
        .update_stage(binding, "worker_attached", Some("valid"), Some(child.id()))
        .unwrap();
    drop(store);
    let corrupt = directory.join("bad.json");
    std::fs::write(&corrupt, b"{broken").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    let summary = store.reconcile_startup(None);
    let _ = child.wait();
    assert_eq!(summary.cleared, 1);
    assert!(store.startup_quarantined());
    assert_eq!(std::fs::read(&corrupt).unwrap(), b"{broken");
    assert!(!directory.join("valid.json").exists());
}

#[test]
fn committed_handoff_without_ledger_is_quarantined_and_preserved() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    let binding = store.create_reserved("handoff", 1, "seat0", 1).unwrap();
    let binding = store
        .update_stage(
            binding,
            "worker_attached",
            Some("handoff"),
            Some(child.id()),
        )
        .unwrap();
    store.mark_handoff_committed(binding).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let summary = store.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(store.startup_quarantined());
    assert!(store.seat_startup_quarantined("seat0"));
    assert!(root.path().join("records/handoff.json").exists());
}

#[test]
fn advanced_stage_without_worker_identity_is_invalid() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store.create_reserved("invalid", 1, "seat0", 1).unwrap();
    let mut record = binding.record.clone();
    record.stage = "preparing_launch".into();
    assert!(validate_record(&record).is_err());
    assert_eq!(
        inspect_worker_identity(&record),
        WorkerIdentityStatus::Indeterminate
    );
}

#[test]
fn precommit_lock_contention_fails_closed() {
    let root = tempdir().unwrap();
    let directory = root.path().join("records");
    let lock = root.path().join("lock");
    let _store = PreCommitRuntimeStore::open(&directory, &lock).unwrap();
    assert!(PreCommitRuntimeStore::open(&directory, &lock).is_err());
}

#[test]
fn symlink_in_ancestor_and_lock_is_rejected() {
    use std::os::unix::fs::symlink;
    let root = tempdir().unwrap();
    let real = root.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = root.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(PreCommitRuntimeStore::open(link.join("records"), root.path().join("lock")).is_err());
    let lock = root.path().join("symlink-lock");
    symlink(root.path().join("other"), &lock).unwrap();
    assert!(PreCommitRuntimeStore::open(root.path().join("records"), lock).is_err());
}

#[test]
fn final_pinned_directory_handle_is_rdonly_and_supports_direct_fsync() {
    use std::os::fd::AsRawFd;

    let root = tempdir().unwrap();
    let directory = root.path().join("records");
    let handle = super::filesystem::open_secure_directory(&directory).unwrap();
    let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::O_PATH, 0);
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    handle.sync_all().unwrap();
}

#[test]
fn unrecognized_and_temporary_entries_quarantine_without_removal() {
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("lock");
    drop(PreCommitRuntimeStore::open(&dir, &lock).unwrap());
    std::fs::write(dir.join(".unfinished.tmp"), b"unfinished").unwrap();
    let store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    assert!(store.startup_quarantined());
    assert_eq!(
        std::fs::read(dir.join(".unfinished.tmp")).unwrap(),
        b"unfinished"
    );
}

#[test]
fn admission_lock_inode_survives_store_replacement() {
    use std::os::unix::fs::MetadataExt;
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("admission.lock");
    let first = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let inode = std::fs::metadata(&lock).unwrap().ino();
    drop(first);
    let _second = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    assert_eq!(std::fs::metadata(lock).unwrap().ino(), inode);
}

#[test]
fn record_operations_remain_bound_to_opened_directory_after_path_replacement() {
    use std::os::unix::fs::symlink;
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let moved = root.path().join("original");
    let replacement = root.path().join("replacement");
    let mut store = PreCommitRuntimeStore::open(&dir, root.path().join("lock")).unwrap();
    std::fs::create_dir(&replacement).unwrap();
    std::fs::rename(&dir, &moved).unwrap();
    symlink(&replacement, &dir).unwrap();
    let binding = store.create_reserved("pinned", 1, "seat0", 1).unwrap();
    assert!(moved.join("pinned.json").exists());
    assert!(!replacement.join("pinned.json").exists());
    store.remove(&binding).unwrap();
}

#[test]
fn capability_restart_quarantines_durable_record_without_touching_live_worker() {
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("lock");
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    {
        let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
        let binding = store
            .create_reserved_with_capability("profile-live", 4, "seat0", 7, true)
            .unwrap();
        store
            .update_stage(
                binding,
                "worker_attached",
                Some("profile-live"),
                Some(child.id()),
            )
            .unwrap();
    }
    let mut reopened = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = reopened.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert_eq!(summary.cleared, 0);
    assert!(reopened.startup_quarantined());
    assert!(reopened.seat_startup_quarantined("seat0"));
    assert!(dir.join("profile-live.json").exists());
    assert!(child.try_wait().unwrap().is_none());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn capability_restart_quarantines_even_before_worker_and_across_boots() {
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("lock");
    {
        let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
        let binding = store
            .create_reserved_with_capability("profile-unsent", 5, "seat0", 9, true)
            .unwrap();
        let mut previous_boot = binding.record.clone();
        previous_boot.boot_id = "boot-previous".into();
        store.commit(previous_boot).unwrap();
    }
    let mut reopened = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = reopened.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert_eq!(summary.cleared, 0);
    assert!(reopened.seat_startup_quarantined("seat0"));
    assert!(dir.join("profile-unsent.json").exists());
}

#[test]
fn capability_format_requires_matching_version_and_flag() {
    let root = tempdir().unwrap();
    let mut store =
        PreCommitRuntimeStore::open(root.path().join("records"), root.path().join("lock")).unwrap();
    let binding = store
        .create_reserved_with_capability("profile-format", 1, "seat0", 1, true)
        .unwrap();
    let mut record = binding.record;
    record.format_version = PRECOMMIT_FORMAT_VERSION;
    assert!(validate_record(&record).is_err());
    record.format_version = CAPABILITY_PRECOMMIT_FORMAT_VERSION;
    record.capability_attempt = false;
    assert!(validate_record(&record).is_err());
}

#[test]
fn capability_transfer_requires_exact_persisted_attempt_and_survives_restart() {
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("lock");
    let pid = std::process::id();
    {
        let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
        let binding = store.create_reserved_with_capability("cap-transfer", 44, "seat0", 7, true).unwrap();
        let _binding = store.update_stage(binding, "worker_attached", Some("cap-transfer"), Some(pid)).unwrap();
        assert!(store.verify_capability_retention("cap-transfer", "seat0", 7, 44, pid).is_ok());
        assert!(store.verify_capability_retention("cap-transfer", "seat0", 7, 45, pid).is_err());
        assert!(store.verify_capability_retention("cap-transfer", "seat1", 7, 44, pid).is_err());
        assert!(store.verify_capability_retention("cap-transfer", "seat0", 8, 44, pid).is_err());
        assert!(store.verify_capability_retention("cap-transfer", "seat0", 7, 44, pid + 1).is_err());
    }
    let mut restarted = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = restarted.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(restarted.seat_startup_quarantined("seat0"));
    assert!(dir.join("cap-transfer.json").exists());
}

#[test]
fn capability_transfer_rejects_missing_persistent_record() {
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let mut store = PreCommitRuntimeStore::open(&dir, root.path().join("lock")).unwrap();
    let pid = std::process::id();
    let binding = store.create_reserved_with_capability("missing-cap", 2, "seat0", 1, true).unwrap();
    let _binding = store.update_stage(binding, "worker_attached", Some("missing-cap"), Some(pid)).unwrap();
    std::fs::remove_file(dir.join("missing-cap.json")).unwrap();
    assert!(store.verify_capability_retention("missing-cap", "seat0", 1, 2, pid).is_err());
}

#[test]
fn process_crash_after_queued_capability_keeps_seat_quarantined() {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    let root = tempdir().unwrap();
    let dir = root.path().join("records");
    let lock = root.path().join("lock");
    let (sender, receiver) = UnixDatagram::pair().unwrap();
    let fd: OwnedFd = tempfile::tempfile().unwrap().into();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        drop(receiver);
        let outcome = (|| -> std::io::Result<()> {
            let mut store = PreCommitRuntimeStore::open(&dir, &lock)?;
            let binding = store.create_reserved_with_capability("crash-cap", 37, "seat0", 3, true)?;
            let _binding = store.update_stage(binding, "worker_attached", Some("crash-cap"), Some(std::process::id()))?;
            crate::capability_transport::send(&sender, &fd, &[47; 32])?;
            Ok(())
        })();
        unsafe { libc::_exit(if outcome.is_ok() { 0 } else { 1 }) };
    }
    drop(sender);
    drop(fd);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    let queued = crate::capability_transport::receive(&receiver, &[47; 32]).unwrap();
    assert!(unsafe { libc::fcntl(queued.as_raw_fd(), libc::F_GETFD) } >= 0);
    let mut store = PreCommitRuntimeStore::open(&dir, &lock).unwrap();
    let summary = store.reconcile_startup(None);
    assert_eq!(summary.quarantined, 1);
    assert!(store.seat_startup_quarantined("seat0"));
    assert!(dir.join("crash-cap.json").exists());
}
