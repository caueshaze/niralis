use std::path::Path;
use std::process::Command;

#[test]
fn r_v1313_4_active_persistence_failpoint_is_isolated_to_cfg_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root");
    let precommit_mod = std::fs::read_to_string(
        root.join("crates/niralis-session/src/launcher/precommit_runtime/mod.rs"),
    )
    .expect("mod.rs readable");
    assert!(precommit_mod.contains("#[cfg(test)]\npub(crate) mod failpoint;"));

    let session_lib =
        std::fs::read_to_string(root.join("crates/niralis-session/src/lib.rs")).unwrap();
    let needles = [
        "PreCommitPersistenceFailpoint",
        "arm_persistence_failpoint_for_test",
        "evaluate_persistence_failpoint",
        "new_persistent_with_precommit_store_for_test",
    ];
    assert!(needles.iter().all(|n| !session_lib.contains(n)));

    for dir in [
        "crates/niralisd",
        "crates/niralis-session-worker",
        "crates/niralisctl",
        "crates/niralis-session/src/bin",
    ] {
        let out = Command::new("git")
            .args(["ls-files", "-z", "--", dir])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(out.status.success());
        for rel in std::str::from_utf8(&out.stdout)
            .unwrap()
            .split('\0')
            .filter(|p| p.ends_with(".rs"))
        {
            let src = std::fs::read_to_string(root.join(rel)).unwrap();
            assert!(
                needles.iter().all(|n| !src.contains(n)),
                "{rel} leaks test failpoint"
            );
        }
    }
}
