use std::fs;

use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::SessionCatalog;

#[test]
fn configured_name_resolves_to_opaque_session_id_for_profile_registration() {
    // Regression (operational validation 2026-12-10): the daemon configured
    // profile "niri" but searched the randomized public SessionId, so
    // startup always failed with "configured profile session 'niri' not
    // found". The stable configured name must resolve to the opaque
    // SessionId used by register_trusted_profile/select_trusted_profile.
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
    let expected = catalog.entries()[0].session_id;
    assert_ne!(catalog.entries()[0].session.id, "niri");
    assert_eq!(
        catalog.session_id_for_configured_name("niri").unwrap(),
        Some(expected)
    );
    // The randomized public id is not a configured name.
    let public_id = catalog.entries()[0].session.id.clone();
    assert_eq!(
        catalog.session_id_for_configured_name(&public_id).unwrap(),
        None
    );
    assert_eq!(
        catalog.session_id_for_configured_name("missing").unwrap(),
        None
    );
}
