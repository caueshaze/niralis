use std::ffi::OsString;
use std::fs;

use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::{SessionCatalog, SessionSourceTrustPolicy};
use crate::DiscoveryError;

#[test]
fn catalog_issues_opaque_generation_bound_selection_without_exposing_exec() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("niri"));
    write_file(
        &temp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri --flag\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let entry = &catalog.entries()[0];
    assert_ne!(entry.session.id, "niri");
    assert!(!entry.session.id.contains("niri --flag"));
    assert_eq!(entry.launch_spec().argv[0], "niri");
    assert_eq!(
        catalog.select(entry.session_id).unwrap().generation(),
        catalog.generation()
    );
}

#[test]
fn validated_selection_produces_exact_single_use_launch_plan() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("niri"));
    write_file(
        &temp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri --flag\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let selection = catalog.select(catalog.entries()[0].session_id).unwrap();
    let plan = selection
        .prepare_launch_for_environment(
            vec![(
                OsString::from("WAYLAND_DISPLAY"),
                OsString::from("wayland-0"),
            )],
            temp.path().to_path_buf(),
        )
        .unwrap();
    assert_eq!(plan.catalog_generation(), catalog.generation());
    assert_eq!(plan.argv()[0], "niri");
    assert_eq!(plan.environment()[0].0, "WAYLAND_DISPLAY");
    assert_eq!(plan.working_directory(), temp.path());
    assert_eq!(plan.consume().0[0], "niri");
}

#[test]
fn same_inode_changed_content_is_detected() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("niri"));
    let desktop = temp.path().join("niri.desktop");
    write_file(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=One\nExec=niri\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let selection = catalog.select(catalog.entries()[0].session_id).unwrap();
    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&desktop).unwrap());
    write_file(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=Two\nExec=niri\n",
    );
    assert_eq!(
        inode,
        std::os::unix::fs::MetadataExt::ino(&fs::metadata(&desktop).unwrap())
    );
    assert!(matches!(
        selection.prepare_launch(),
        Err(DiscoveryError::SessionSelectionChanged)
    ));
}

#[test]
fn replaced_executable_is_rejected_before_preparation() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let executable = bin.join("niri");
    make_executable(&executable);
    let desktop = temp.path().join("niri.desktop");
    write_file(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let selection = catalog.select(catalog.entries()[0].session_id).unwrap();
    write_file(&executable, "#!/bin/sh\necho replaced\n");
    assert!(matches!(
        selection.prepare_launch(),
        Err(DiscoveryError::SessionSelectionChanged)
    ));
}

#[test]
fn reload_rejects_stale_selection_and_replacement_cannot_reuse_it() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("one"));
    make_executable(&bin.join("two"));
    write_file(
        &temp.path().join("session.desktop"),
        "[Desktop Entry]\nType=Application\nName=One\nExec=one\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let old = SessionCatalog::load(&config).unwrap();
    let old_id = old.entries()[0].session_id;
    fs::rename(
        temp.path().join("session.desktop"),
        temp.path().join("old.desktop"),
    )
    .unwrap();
    write_file(
        &temp.path().join("session.desktop"),
        "[Desktop Entry]\nType=Application\nName=Two\nExec=two\n",
    );
    let fresh = old.reload(&config).unwrap();
    assert_ne!(old.generation(), fresh.generation());
    assert!(matches!(
        fresh.select(old_id),
        Err(DiscoveryError::StaleSessionSelection)
    ));
}

#[test]
fn changed_entry_is_rejected_at_preparation_without_reinterpretation() {
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("one"));
    make_executable(&bin.join("two"));
    let desktop = temp.path().join("session.desktop");
    write_file(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=One\nExec=one\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let selection = catalog.select(catalog.entries()[0].session_id).unwrap();
    write_file(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=Two\nExec=two!!\n",
    );
    assert!(matches!(
        catalog.prepare_launch(&selection),
        Err(DiscoveryError::SessionSelectionChanged)
    ));
}

#[test]
fn symlink_is_rejected_even_when_target_is_valid() {
    let temp = tempdir();
    let target = temp.path().join("target.desktop");
    write_file(
        &target,
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri\n",
    );
    std::os::unix::fs::symlink(&target, temp.path().join("niri.desktop")).unwrap();
    let config = crate::sessions::SessionDiscoveryConfig {
        wayland_dirs: vec![temp.path().to_path_buf()],
        include_x11: false,
        x11_dirs: Vec::new(),
        exec_search_path: Vec::new(),
        source_trust: SessionSourceTrustPolicy::Permissive,
    };
    assert!(SessionCatalog::load(&config).unwrap().entries().is_empty());
}

#[test]
fn public_catalog_ids_resolve_but_symbolic_names_do_not_authorize_login() {
    use crate::sessions::SessionDirectory;
    let temp = tempdir();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("niri"));
    write_file(
        &temp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![bin];
    let catalog = SessionCatalog::load(&config).unwrap();
    let sessions = catalog.list_sessions().unwrap();
    let id = &sessions[0].id;
    assert_eq!(
        catalog.configured_session_id("niri").unwrap().as_ref(),
        Some(id)
    );
    assert!(catalog.resolve_launch_spec(id).unwrap().is_some());
    assert!(SessionDirectory::prepare_launch(&catalog, id)
        .unwrap()
        .is_some());
    assert!(catalog.resolve_launch_spec("niri").unwrap().is_none());
    assert!(catalog.resolve_launch_spec("invalid").unwrap().is_none());
    assert!(catalog.configured_session_id("missing").unwrap().is_none());
}

#[test]
fn duplicate_symbolic_names_are_rejected_by_real_catalog() {
    let temp = tempdir();
    let other = temp.path().join("other");
    fs::create_dir(&other).unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    make_executable(&bin.join("niri"));
    for dir in [temp.path(), other.as_path()] {
        write_file(
            &dir.join("niri.desktop"),
            "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri\n",
        );
    }
    let mut config = config_for(temp.path());
    config.wayland_dirs.push(other);
    config.exec_search_path = vec![bin];
    assert!(matches!(
        SessionCatalog::load(&config),
        Err(DiscoveryError::DuplicateSessionIdentity)
    ));
}
