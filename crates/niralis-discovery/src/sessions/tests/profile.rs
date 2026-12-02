use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, SessionCatalog, SessionDirectory,
};
use crate::DiscoveryError;

fn profile_doc(id: &str, exe: &std::path::Path, args: &[&str]) -> String {
    let mut argv = vec![exe.to_string_lossy().into_owned()];
    argv.extend(args.iter().map(|s| (*s).to_owned()));
    format!(
        r#"{{"version":1,"id":{},"executable":{},"argv":{}}}"#,
        serde_json::to_string(id).unwrap(),
        serde_json::to_string(exe.to_str().unwrap()).unwrap(),
        serde_json::to_string(&argv).unwrap(),
    )
}

#[test]
fn explicit_profile_is_registered_bound_and_preserves_argv() {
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
    let profile_path = temp.path().join("profile.json");
    let doc = profile_doc(
        "test-profile",
        &exe,
        &["argument with spaces", "$HOME && ; 'x'"],
    );
    write_file(&profile_path, &doc);
    let session = catalog.entries()[0].session_id;
    let public_id = catalog.entries()[0].session.id.clone();

    let registered_id = catalog
        .register_trusted_profile_with_fixture(session, &profile_path, temp.path())
        .unwrap();
    assert_eq!(registered_id, "test-profile");

    let resolved = catalog
        .resolve_session_launch(
            &public_id,
            &LaunchModeSelector::TrustedProfile {
                profile_id: "test-profile".into(),
            },
        )
        .unwrap()
        .expect("resolved trusted profile");
    assert_eq!(resolved.mode, LaunchMode::TrustedProfile);
    assert_eq!(resolved.authority_id, Some(catalog.authority_id()));
    assert_eq!(resolved.catalog_generation, Some(catalog.generation()));
    let PreparedLaunchPayload::TrustedProfile {
        prepared_launch, ..
    } = resolved.payload
    else {
        panic!("expected trusted profile payload");
    };
    assert_eq!(prepared_launch.launch_mode(), LaunchMode::TrustedProfile);
    // The fixture has no operational root or fs-verity; no capability may escape.
    assert!(prepared_launch.capture_verified_executable().is_err());
    assert_eq!(prepared_launch.profile().unwrap().id(), "test-profile");
    assert_eq!(prepared_launch.argv()[1], "argument with spaces");
    assert_eq!(prepared_launch.argv()[2], "$HOME && ; 'x'");

    let traditional = catalog
        .resolve_session_launch(&public_id, &LaunchModeSelector::Traditional)
        .unwrap()
        .expect("resolved traditional");
    assert_eq!(traditional.mode, LaunchMode::Traditional);
    let PreparedLaunchPayload::Traditional {
        prepared_launch: Some(trad),
        ..
    } = traditional.payload
    else {
        panic!("expected traditional payload");
    };
    assert_eq!(trad.argv()[1], "--desktop");
    assert!(trad.profile().is_none());
    assert!(trad.capture_verified_executable().is_err());
}

#[test]
fn parser_rejects_invalid_profiles_under_root_owned_fixture_and_permissive_policy() {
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
    let profile = temp.path().join("profile.json");

    let valid = profile_doc("test", &exe, &[]);
    let exe_str = serde_json::to_string(exe.to_str().unwrap()).unwrap();
    let invalid_cases = [
        valid.replace("\"version\":1", "\"version\":0"),
        valid.replace("\"version\":1", "\"version\":2"),
        "not-json".to_owned(),
        format!(
            r#"{{"version":1,"id":"test","executable":{exe_str},"argv":[{exe_str}],"extra":1}}"#
        ),
        format!(r#"{{"version":1,"id":"test","executable":{exe_str},"argv":[]}}"#),
        format!(r#"{{"version":1,"id":"test","executable":{exe_str},"argv":[{exe_str},""]}}"#),
        format!(r#"{{"version":1,"id":"test","executable":{exe_str},"argv":["/other/exe"]}}"#),
    ];
    for case in invalid_cases {
        write_file(&profile, &case);
        assert!(
            matches!(
                catalog.register_trusted_profile_with_fixture(session, &profile, temp.path()),
                Err(DiscoveryError::InvalidLaunchSpec)
            ),
            "expected InvalidLaunchSpec for {case}"
        );
    }
    assert!(matches!(
        catalog.register_trusted_profile_with_fixture(
            session,
            &temp.path().join("missing.json"),
            temp.path()
        ),
        Err(DiscoveryError::SessionSelectionChanged)
    ));

    write_file(&profile, &valid);
    assert!(matches!(
        catalog.register_trusted_profile(session, &profile),
        Err(DiscoveryError::UntrustedSessionSource { .. })
    ));
    let plan = catalog.select(session).unwrap().prepare_launch().unwrap();
    assert_eq!(plan.argv()[1], "--desktop");
    assert!(plan.profile().is_none());
}

#[test]
fn unknown_path_like_duplicate_and_cross_session_profile_ids_are_rejected() {
    let temp = tempdir();
    let exe = temp.path().join("compositor");
    make_executable(&exe);
    make_executable(&temp.path().join("desktop"));
    write_file(
        &temp.path().join("one.desktop"),
        "[Desktop Entry]\nType=Application\nName=One\nExec=desktop --one\n",
    );
    write_file(
        &temp.path().join("two.desktop"),
        "[Desktop Entry]\nType=Application\nName=Two\nExec=desktop --two\n",
    );
    let mut config = config_for(temp.path());
    config.exec_search_path = vec![temp.path().to_path_buf()];
    let mut catalog = SessionCatalog::load(&config).unwrap();
    let s1 = catalog.entries()[0].session_id;
    let s2 = catalog.entries()[1].session_id;
    let p1 = temp.path().join("p1.json");
    let p2 = temp.path().join("p2.json");
    write_file(&p1, &profile_doc("alpha", &exe, &["--a"]));
    write_file(&p2, &profile_doc("alpha", &exe, &["--b"]));
    catalog
        .register_trusted_profile_with_fixture(s1, &p1, temp.path())
        .unwrap();

    assert!(matches!(
        catalog.register_trusted_profile_with_fixture(s2, &p2, temp.path()),
        Err(DiscoveryError::DuplicateSessionIdentity)
    ));
    assert!(matches!(
        catalog.register_trusted_profile_with_fixture(s1, &p1, temp.path()),
        Err(DiscoveryError::DuplicateSessionIdentity)
    ));
    assert!(matches!(
        catalog.select_trusted_profile(s1, "missing"),
        Err(DiscoveryError::InvalidLaunchSpec)
    ));
    assert!(matches!(
        catalog.select_trusted_profile(s1, p1.to_str().unwrap()),
        Err(DiscoveryError::InvalidLaunchSpec)
    ));
    assert!(matches!(
        catalog.select_trusted_profile(s2, "alpha"),
        Err(DiscoveryError::InvalidLaunchSpec)
    ));

    let s1_public = catalog.entries()[0].session.id.clone();
    assert!(catalog
        .resolve_session_launch(
            &s1_public,
            &LaunchModeSelector::TrustedProfile {
                profile_id: "missing".into(),
            },
        )
        .is_err());

    let desktop_dir = crate::sessions::DesktopSessionDirectory::new(config);
    assert!(matches!(
        desktop_dir.resolve_session_launch(
            "one",
            &LaunchModeSelector::TrustedProfile {
                profile_id: "alpha".into(),
            },
        ),
        Err(DiscoveryError::InvalidLaunchSpec)
    ));
}
