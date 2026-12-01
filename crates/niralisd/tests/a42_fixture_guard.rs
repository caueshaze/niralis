use std::path::PathBuf;

#[test]
fn release_fixture_guard_is_independent_of_debug_assertions() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let dir = tempfile::tempdir().unwrap();
    let build_script = dir.path().join("discovery-build-script");
    let compile = std::process::Command::new("rustc")
        .args(["--edition=2021", "-C", "debug-assertions=yes"])
        .arg(workspace.join("crates/niralis-discovery/build.rs"))
        .arg("-o")
        .arg(&build_script)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    for (profile, fixtures, success) in [
        ("debug", true, true),
        ("release", true, false),
        ("release", false, true),
    ] {
        let mut command = std::process::Command::new(&build_script);
        command
            .env("PROFILE", profile)
            .env_remove("CARGO_FEATURE_TEST_FIXTURES");
        if fixtures {
            command.env("CARGO_FEATURE_TEST_FIXTURES", "1");
        }
        let result = command.output().unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        if !success {
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("test-fixtures are prohibited")
            );
        }
    }
}
