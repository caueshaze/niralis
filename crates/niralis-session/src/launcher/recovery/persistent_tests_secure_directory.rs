use super::*;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;

#[test]
fn open_secure_directory_traverses_search_only_ancestors_without_read_permission() {
    use crate::launcher::precommit_runtime::PreCommitRuntimeStore;

    let root = tempdir().unwrap();
    let var = root.path().join("var_sim");
    let lib = var.join("lib_sim");
    let niralis = lib.join("niralis_sim");
    let admission_records = niralis.join("records");
    let recovery_records = niralis.join("recovery");
    fs::create_dir_all(&admission_records).unwrap();
    fs::create_dir_all(&recovery_records).unwrap();
    fs::set_permissions(&var, fs::Permissions::from_mode(0o100)).unwrap();
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o100)).unwrap();

    let result = (|| {
        let mut admission =
            PreCommitRuntimeStore::open(&admission_records, root.path().join("admission.lock"))?;
        let binding = admission.create_reserved("traversal-admission", 1, "seat0", 1)?;
        admission.remove(&binding)?;

        let mut ledger =
            PersistentRecoveryLedger::open(&recovery_records, root.path().join("recovery.lock"))?;
        ledger.create(super::record("traversal-recovery"))?;
        ledger.mark_record_resolved("traversal-recovery")?;
        ledger.remove_resolved("traversal-recovery")?;
        Ok::<_, std::io::Error>(())
    })();

    fs::set_permissions(&lib, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&var, fs::Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
    assert!(!admission_records.join("traversal-admission.json").exists());
    assert!(!recovery_records.join("traversal-recovery.json").exists());
}
