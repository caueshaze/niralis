use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::{SessionCatalog, SessionDirectory};

fn catalog_with_profiles(profile_ids: &[&str]) -> (tempfile::TempDir, SessionCatalog, String) {
    let temp = tempdir();
    let exe = temp.path().join("compositor");
    make_executable(&exe);
    make_executable(&temp.path().join("desktop"));
    write_file(
        &temp.path().join("session.desktop"),
        "[Desktop Entry]\nType=Application\nName=Desktop\nExec=desktop --desktop\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![temp.path().to_path_buf()];
    let mut catalog = SessionCatalog::load(&config).unwrap();
    let session = catalog.entries()[0].session_id;
    let public_id = catalog.entries()[0].session.id.clone();
    for id in profile_ids {
        let exe_json = serde_json::to_string(exe.to_str().unwrap()).unwrap();
        let doc = format!(
            r#"{{"version":1,"id":{},"executable":{exe_json},"argv":[{exe_json}]}}"#,
            serde_json::to_string(id).unwrap()
        );
        let path = temp.path().join(format!("profile-{id}.json"));
        write_file(&path, &doc);
        catalog
            .register_trusted_profile_with_fixture(session, &path, temp.path())
            .unwrap();
    }
    (temp, catalog, public_id)
}

#[test]
fn trusted_profile_id_resolves_public_id_only() {
    let (_temp, catalog, public_id) = catalog_with_profiles(&["test-profile"]);
    assert_eq!(
        catalog.trusted_profile_id(&public_id).unwrap(),
        Some("test-profile".to_owned())
    );
    // The configured desktop-entry name is not the public catalog id.
    assert_eq!(catalog.trusted_profile_id("session").unwrap(), None);
    assert_eq!(catalog.trusted_profile_id("unknown-id").unwrap(), None);

    let boxed: Box<SessionCatalog> = Box::new(catalog);
    assert_eq!(
        boxed.trusted_profile_id(&public_id).unwrap(),
        Some("test-profile".to_owned())
    );
}

#[test]
fn trusted_profile_id_without_registration_is_none() {
    let (_temp, catalog, public_id) = catalog_with_profiles(&[]);
    assert_eq!(catalog.trusted_profile_id(&public_id).unwrap(), None);
}

#[test]
fn trusted_profile_id_duplicate_registration_fails_closed() {
    let (_temp, catalog, public_id) = catalog_with_profiles(&["profile-a", "profile-b"]);
    assert!(matches!(
        catalog.trusted_profile_id(&public_id),
        Err(crate::DiscoveryError::DuplicateSessionIdentity)
    ));
}

#[test]
fn d2_unavailable_profile_never_downgrades_or_reloads_ready() {
    use crate::{DiscoveryError, LaunchModeSelector};
    let (temp, mut catalog, public_id) = catalog_with_profiles(&[]);
    let id = catalog.entries()[0].session_id;
    let prepared = SessionDirectory::prepare_launch(&catalog, &public_id)
        .unwrap()
        .unwrap();
    catalog.retain_unavailable_profile(id).unwrap();
    assert!(matches!(
        catalog.trusted_profile_id(&public_id),
        Err(DiscoveryError::RecoveryCaptureBlocked)
    ));
    assert!(catalog.select(id).is_err());
    assert!(catalog.select_public(&public_id).is_err());
    assert!(SessionDirectory::prepare_launch(&catalog, &public_id).is_err());
    assert!(catalog.resolve_launch_spec(&public_id).is_err());
    for mode in [
        LaunchModeSelector::Traditional,
        LaunchModeSelector::TrustedProfile {
            profile_id: "p".into(),
        },
    ] {
        assert!(catalog.resolve_session_launch(&public_id, &mode).is_err());
    }
    assert!(catalog.acquire_active_launch_permit(&prepared).is_err());
    assert_eq!(
        catalog.unavailable_profile_sessions().unwrap(),
        vec![public_id]
    );
    assert_eq!(catalog.list_sessions().unwrap().len(), 1);
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![temp.path().to_path_buf()];
    let reloaded = catalog.reload(&config).unwrap();
    let mut replaced = reloaded.replace_authority(&config).unwrap();
    let public = &replaced.entries()[0].session.id;
    assert!(matches!(
        replaced.trusted_profile_id(public),
        Err(DiscoveryError::RecoveryCaptureBlocked)
    ));
    assert!(SessionDirectory::prepare_launch(&replaced, public).is_err());
    assert!(replaced
        .register_trusted_profile_with_fixture(
            replaced.entries()[0].session_id,
            &temp.path().join("absent.json"),
            temp.path()
        )
        .is_err());
}
