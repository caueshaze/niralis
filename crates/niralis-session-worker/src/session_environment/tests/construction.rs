use super::super::{build_session_environment, desktop_session_from_source};
use crate::UnixIdentity;
use std::path::PathBuf;

fn identity() -> UnixIdentity {
    UnixIdentity {
        username: "fixture-user".to_owned(),
        uid: 65534,
        gid: 65534,
        home: PathBuf::from("/"),
        shell: PathBuf::from("/bin/bash"),
    }
}

#[test]
fn session_environment_is_server_constructed_and_deterministic() {
    let runtime = tempfile::tempdir().unwrap();
    let locale = vec![("LC_TIME".to_owned(), "C.UTF-8".to_owned())];
    let first = build_session_environment(
        &identity(),
        runtime.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        7,
        &locale,
    )
    .unwrap();
    let second = build_session_environment(
        &identity(),
        runtime.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        7,
        &locale,
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.value("USER"), Some("fixture-user"));
    assert_eq!(first.value("PATH"), Some("/usr/local/bin:/usr/bin:/bin"));
    assert_eq!(first.value("XDG_CURRENT_DESKTOP"), Some("niri"));
    assert_eq!(first.value("DESKTOP_SESSION"), Some("niri"));
    assert_eq!(first.value("LD_PRELOAD"), None);
    assert_eq!(first.value("TEST_NIRALIS_LEAK"), None);
}

#[test]
fn user_bus_is_included_only_when_the_validated_runtime_contains_a_socket() {
    let runtime = tempfile::tempdir().unwrap();
    let without_bus = build_session_environment(
        &identity(),
        runtime.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        7,
        &[],
    )
    .unwrap();
    assert_eq!(without_bus.value("DBUS_SESSION_BUS_ADDRESS"), None);
    let _listener = match std::os::unix::net::UnixListener::bind(runtime.path().join("bus")) {
        Ok(listener) => listener,
        Err(error) if matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {
            return
        }
        Err(error) => panic!("user-bus socket fixture failed: {error}"),
    };
    let with_bus = build_session_environment(
        &identity(),
        runtime.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        7,
        &[],
    )
    .unwrap();
    assert!(with_bus
        .value("DBUS_SESSION_BUS_ADDRESS")
        .is_some_and(|value| value.starts_with("unix:path=")));
}

#[test]
fn invalid_or_symlinked_home_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = root.path().join("home");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut identity = identity();
    identity.home = link;
    assert!(build_session_environment(
        &identity,
        root.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        7,
        &[]
    )
    .is_err());
}

#[test]
fn world_writable_home_is_rejected_even_when_root_owned() {
    let runtime = tempfile::tempdir().unwrap();
    let mut identity = identity();
    identity.home = PathBuf::from("/tmp");
    assert!(build_session_environment(
        &identity,
        runtime.path(),
        "wayland",
        "user",
        "niri",
        "c1",
        "seat0",
        1,
        &[]
    )
    .is_err());
}

#[test]
fn xdg_seat_vtnr_and_desktop_values_come_from_session_context_and_catalog() {
    let runtime = tempfile::tempdir().unwrap();
    let desktop = desktop_session_from_source(
        PathBuf::from("/usr/share/wayland-sessions/niri.desktop").as_path(),
    )
    .unwrap();
    let environment = build_session_environment(
        &identity(),
        runtime.path(),
        "wayland",
        "user",
        &desktop,
        "c42",
        "seat7",
        9,
        &[],
    )
    .unwrap();
    assert_eq!(environment.value("XDG_SESSION_DESKTOP"), Some("niri"));
    assert_eq!(environment.value("XDG_SEAT"), Some("seat7"));
    assert_eq!(environment.value("XDG_VTNR"), Some("9"));
    assert_eq!(environment.value("XDG_SESSION_ID"), Some("c42"));
}
