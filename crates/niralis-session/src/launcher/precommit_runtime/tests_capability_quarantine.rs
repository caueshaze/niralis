use super::*;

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
        let binding = store
            .create_reserved_with_capability("cap-transfer", 44, "seat0", 7, true)
            .unwrap();
        let _binding = store
            .update_stage(binding, "worker_attached", Some("cap-transfer"), Some(pid))
            .unwrap();
        assert!(store
            .verify_capability_retention("cap-transfer", "seat0", 7, 44, pid)
            .is_ok());
        assert!(store
            .verify_capability_retention("cap-transfer", "seat0", 7, 45, pid)
            .is_err());
        assert!(store
            .verify_capability_retention("cap-transfer", "seat1", 7, 44, pid)
            .is_err());
        assert!(store
            .verify_capability_retention("cap-transfer", "seat0", 8, 44, pid)
            .is_err());
        assert!(store
            .verify_capability_retention("cap-transfer", "seat0", 7, 44, pid + 1)
            .is_err());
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
    let binding = store
        .create_reserved_with_capability("missing-cap", 2, "seat0", 1, true)
        .unwrap();
    let _binding = store
        .update_stage(binding, "worker_attached", Some("missing-cap"), Some(pid))
        .unwrap();
    std::fs::remove_file(dir.join("missing-cap.json")).unwrap();
    assert!(store
        .verify_capability_retention("missing-cap", "seat0", 1, 2, pid)
        .is_err());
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
            let binding =
                store.create_reserved_with_capability("crash-cap", 37, "seat0", 3, true)?;
            let _binding = store.update_stage(
                binding,
                "worker_attached",
                Some("crash-cap"),
                Some(std::process::id()),
            )?;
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
