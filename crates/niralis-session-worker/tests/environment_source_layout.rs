use std::path::Path;

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
}

fn source(relative: &str) -> String {
    std::fs::read_to_string(workspace_root().join(relative))
        .unwrap_or_else(|error| panic!("{relative} must be readable: {error}"))
}

#[test]
fn greeter_protocol_has_no_environment_or_exec_injection_fields() {
    let protocol = source("crates/niralis-protocol/src/lib.rs");
    let login = protocol
        .split("Login {")
        .nth(1)
        .and_then(|tail| tail.split("},").next())
        .expect("login request variant");
    for forbidden in ["environment", "command", "argv", "path"] {
        assert!(
            !login.contains(forbidden),
            "greeter Login request must not contain `{forbidden}`"
        );
    }
}

#[test]
fn child_and_probe_only_use_the_sealed_session_environment() {
    let child = source("crates/niralis-session-worker/src/session_child/environment_exec.rs");
    assert!(child.contains("libc::clearenv"));
    assert!(child.contains("runtime.environment.entries()"));
    assert!(child.contains("forbidden_variables_present"));
    assert!(!child.contains("std::env::var_os"));

    let child_core = source("crates/niralis-session-worker/src/session_child/child_core.rs");
    assert!(child_core.contains("std::env::set_current_dir(&home)"));

    let probe =
        source("crates/niralis-session-worker/src/bin/niralis-session-probe/handoff_exec.rs");
    assert!(probe.contains("environment.entries()"));
    assert!(!probe.contains("std::env::var"));
    assert!(!probe.contains("PATH=/usr/local/bin"));
}

#[test]
fn only_the_environment_builder_selects_session_environment_keys() {
    let builder = format!(
        "{}{}",
        source("crates/niralis-session-worker/src/session_environment/model.rs"),
        source("crates/niralis-session-worker/src/session_environment/builder.rs"),
    );
    assert!(builder.contains("pub struct SessionEnvironment"));
    assert!(builder.contains("build_session_environment"));
    assert!(builder.contains("safe_locale_entries"));
    assert!(builder.contains("validated_user_bus_address"));

    let opened =
        source("crates/niralis-session-worker/src/runtime/pam_session/opened_environment.rs");
    assert!(opened.contains("build_session_environment"));

    let pre_open = format!(
        "{}{}",
        source("crates/niralis-session-worker/src/runtime/pam_session/pre_open.rs"),
        source("crates/niralis-session-worker/src/runtime/pam_session/pre_open_catalog.rs"),
    );
    assert!(pre_open.contains("desktop_session_from_source"));
}

#[test]
fn niri_compatibility_launcher_cannot_reintroduce_a_mutable_path() {
    let unit = source("systemd/user/niri.service.d/90-niralis-session-environment.conf");
    assert!(unit.contains("Environment=PATH=/usr/local/bin:/usr/bin:/bin"));

    let installer = source("scripts/install-local.sh");
    assert!(installer.contains("systemd/user/niri.service.d/90-niralis-session-environment.conf"));
}
