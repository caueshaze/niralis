use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::SessionCatalog;
use crate::DiscoveryError;

#[test]
fn explicit_profile_is_generation_bound_and_preserves_argv() {
    let temp = tempdir();
    let exe = temp.path().join("compositor");
    make_executable(&exe);
    let desktop_exe = temp.path().join("desktop");
    make_executable(&desktop_exe);
    write_file(
        &temp.path().join("session.desktop"),
        "[Desktop Entry]\nType=Application\nName=Desktop\nExec=desktop --desktop\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![temp.path().to_path_buf()];
    let catalog = SessionCatalog::load(&config).unwrap();
    let profile = temp.path().join("profile.json");
    let document = format!(
        r#"{{"version":1,"id":"test","executable":{},"argv":[{},"argument with spaces"]}}"#,
        serde_json::to_string(exe.to_str().unwrap()).unwrap(),
        serde_json::to_string(exe.to_str().unwrap()).unwrap()
    );
    write_file(&profile, &document);
    let session = catalog.entries()[0].session_id;
    let selected = catalog.select_trusted_profile(session, &profile).unwrap();
    let plan = catalog.prepare_trusted_profile(&selected).unwrap();
    assert_eq!(plan.profile().unwrap().id(), "test");
    assert_eq!(plan.argv()[1], "argument with spaces");
    let traditional = catalog.select(session).unwrap().prepare_launch().unwrap();
    assert_eq!(traditional.argv()[1], "--desktop");
    assert!(traditional.profile().is_none());
    assert!(matches!(
        catalog
            .reload(&config)
            .unwrap()
            .prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    write_file(
        &profile,
        &document.replace("argument with spaces", "changed"),
    );
    assert!(catalog.prepare_trusted_profile(&selected).is_err());
    write_file(&profile, &document);
    let selected = catalog.select_trusted_profile(session, &profile).unwrap();
    write_file(&exe, "#!/bin/sh\necho changed\n");
    assert!(catalog.prepare_trusted_profile(&selected).is_err());
    assert!(catalog
        .select_trusted_profile(session, &temp.path().join("missing"))
        .is_err());
    write_file(
        &profile,
        &document.replace("\"version\":1", "\"version\":2"),
    );
    assert!(catalog.select_trusted_profile(session, &profile).is_err());
    write_file(&profile, "invalid");
    assert!(catalog.select_trusted_profile(session, &profile).is_err());
}
