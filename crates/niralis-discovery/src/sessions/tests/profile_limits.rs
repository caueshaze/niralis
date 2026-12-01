use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::{profile_budget::MAX_PROFILES, SessionCatalog};

#[test]
fn profile_count_is_bounded_before_another_capture() {
    let temp = tempdir();
    let exe = temp.path().join("desktop");
    make_executable(&exe);
    write_file(
        &temp.path().join("session.desktop"),
        "[Desktop Entry]\nType=Application\nName=Desktop\nExec=desktop\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![temp.path().to_owned()];
    let mut catalog = SessionCatalog::load(&config).unwrap();
    let session = catalog.entries()[0].session_id;
    for number in 0..MAX_PROFILES {
        let profile = temp.path().join(format!("profile-{number}.json"));
        let document = serde_json::json!({"version": 1, "id": format!("p{number}"), "executable": exe, "argv": [exe]});
        write_file(&profile, &document.to_string());
        catalog
            .register_trusted_profile_with_fixture(session, &profile, temp.path())
            .unwrap();
    }
    let nonexistent = temp.path().join("not-read.json");
    assert!(matches!(
        catalog.register_trusted_profile_with_fixture(session, &nonexistent, temp.path()),
        Err(crate::DiscoveryError::SessionSelectionChanged)
    ));
}
