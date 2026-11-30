use std::sync::mpsc;

use super::fixtures::{config_for, make_executable, tempdir, write_file};
use crate::sessions::{LaunchModeSelector, SessionCatalog, SessionDirectory};
use crate::DiscoveryError;

fn setup_catalog_with_profile() -> (
    tempfile::TempDir,
    crate::SessionDiscoveryConfig,
    SessionCatalog,
    std::path::PathBuf,
    std::path::PathBuf,
) {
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
    let profile = temp.path().join("profile.json");
    let exe_str = serde_json::to_string(exe.to_str().unwrap()).unwrap();
    write_file(
        &profile,
        &format!(r#"{{"version":1,"id":"test","executable":{exe_str},"argv":[{exe_str},"--p"]}}"#),
    );
    let session = catalog.entries()[0].session_id;
    catalog
        .register_trusted_profile_with_fixture(session, &profile, temp.path())
        .unwrap();
    (temp, config, catalog, profile, exe)
}

#[test]
fn stale_selection_is_rejected_on_both_new_and_old_catalog_after_reload_or_revoke() {
    let (_temp, config, old, profile, exe) = setup_catalog_with_profile();
    let session = old.entries()[0].session_id;
    let public_id = old.entries()[0].session.id.clone();
    let selected = old.select_trusted_profile(session, "test").unwrap();

    let fresh = old.reload(&config).unwrap();
    assert_eq!(fresh.authority_id(), old.authority_id());
    assert_ne!(fresh.generation(), old.generation());
    assert!(matches!(
        fresh.prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    assert!(matches!(
        old.prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    assert!(matches!(
        old.resolve_session_launch(
            &public_id,
            &LaunchModeSelector::TrustedProfile {
                profile_id: "test".into(),
            },
        ),
        Err(DiscoveryError::StaleSessionSelection)
    ));

    let fresh_session = fresh.entries()[0].session_id;
    let fresh_selected = fresh.select_trusted_profile(fresh_session, "test").unwrap();
    let doc = std::fs::read_to_string(&profile).unwrap();
    write_file(&profile, &doc.replace("--p", "--changed"));
    assert!(matches!(
        fresh.prepare_trusted_profile(&fresh_selected),
        Err(DiscoveryError::SessionSelectionChanged)
    ));
    write_file(&profile, &doc);
    let fresh2 = fresh.reload(&config).unwrap();
    let s2 = fresh2.entries()[0].session_id;
    let sel2 = fresh2.select_trusted_profile(s2, "test").unwrap();
    write_file(&exe, "#!/bin/sh\necho mutated\n");
    assert!(matches!(
        fresh2.prepare_trusted_profile(&sel2),
        Err(DiscoveryError::SessionSelectionChanged)
    ));
    fresh2.revoke_authority().unwrap();
    assert!(matches!(
        fresh2.select_trusted_profile(s2, "test"),
        Err(DiscoveryError::StaleSessionSelection)
    ));
}

#[test]
fn different_authority_with_equal_generation_number_is_rejected() {
    let (_temp, config, old, _profile, _exe) = setup_catalog_with_profile();
    let session = old.entries()[0].session_id;
    let selected = old.select_trusted_profile(session, "test").unwrap();

    let replaced = old.replace_authority(&config).unwrap();
    assert_eq!(replaced.generation(), old.generation());
    assert_ne!(replaced.authority_id(), old.authority_id());
    assert!(matches!(
        replaced.prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    assert!(matches!(
        old.prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));

    let independent = SessionCatalog::load(&config).unwrap();
    assert_eq!(independent.generation(), old.generation());
    assert_ne!(independent.authority_id(), old.authority_id());
    assert!(matches!(
        independent.prepare_trusted_profile(&selected),
        Err(DiscoveryError::StaleSessionSelection)
    ));
}

#[test]
fn concurrent_reload_invalidates_in_flight_profile_preparation_at_barrier() {
    let (_temp, config, catalog, _profile, _exe) = setup_catalog_with_profile();
    let session = catalog.entries()[0].session_id;
    let selected = catalog.select_trusted_profile(session, "test").unwrap();
    let reload_handle = catalog.clone();
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (proceed_tx, proceed_rx) = mpsc::sync_channel(0);

    std::thread::scope(|scope| {
        let config_ref = &config;
        let reloader = scope.spawn(move || {
            entered_rx.recv().unwrap();
            let next = reload_handle.reload(config_ref).unwrap();
            proceed_tx.send(()).unwrap();
            next
        });
        let result = catalog.prepare_profile_with_barrier(&selected, || {
            entered_tx.send(()).unwrap();
            proceed_rx.recv().unwrap();
        });
        assert!(matches!(result, Err(DiscoveryError::StaleSessionSelection)));
        let next = reloader.join().unwrap();
        let next_session = next.entries()[0].session_id;
        assert!(next.select_trusted_profile(next_session, "test").is_ok());
    });
}

#[test]
fn stale_catalog_snapshot_cannot_revoke_newer_reloaded_or_replaced_authority() {
    let (_temp, config, old, _profile, _exe) = setup_catalog_with_profile();
    let fresh = old.reload(&config).unwrap();
    assert!(matches!(
        old.revoke_authority(),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    let fresh_session = fresh.entries()[0].session_id;
    let selected = fresh.select_trusted_profile(fresh_session, "test").unwrap();
    assert!(fresh.prepare_trusted_profile(&selected).is_ok());

    let replaced = fresh.replace_authority(&config).unwrap();
    assert!(matches!(
        fresh.revoke_authority(),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    assert!(matches!(
        old.revoke_authority(),
        Err(DiscoveryError::StaleSessionSelection)
    ));
    let rep_session = replaced.entries()[0].session_id;
    let rep_selected = replaced
        .select_trusted_profile(rep_session, "test")
        .unwrap();
    let prepared = replaced.prepare_trusted_profile(&rep_selected).unwrap();
    assert!(prepared.lock_active_authority().is_ok());

    // Barrier race: stale clone attempts revoke concurrently after reload wins.
    let stale_for_race = replaced.clone();
    let (reloaded_tx, reloaded_rx) = mpsc::sync_channel(0);
    std::thread::scope(|scope| {
        let revoker = scope.spawn(move || {
            reloaded_rx.recv().unwrap();
            stale_for_race.revoke_authority()
        });
        let latest = replaced.reload(&config).unwrap();
        reloaded_tx.send(()).unwrap();
        assert!(matches!(
            revoker.join().unwrap(),
            Err(DiscoveryError::StaleSessionSelection)
        ));
        let latest_session = latest.entries()[0].session_id;
        assert!(latest
            .select_trusted_profile(latest_session, "test")
            .is_ok());
        assert!(latest.revoke_authority().is_ok());
        assert!(matches!(
            latest.revoke_authority(),
            Err(DiscoveryError::StaleSessionSelection)
        ));
    });
}
