use super::*;
use crate::config::{ProfileSupervisorConfig, TrustedProfileConfig};
use niralis_discovery::{LaunchModeSelector, ProfileCaptureStartupState};

fn fixture() -> (tempfile::TempDir, Config) {
    let temp = tempfile::tempdir().unwrap();
    for name in ["one", "two"] {
        std::fs::write(
            temp.path().join(format!("{name}.desktop")),
            format!("[Desktop Entry]\nType=Application\nName={name}\nExec=/bin/true\n"),
        )
        .unwrap();
    }
    let mut config = Config::default();
    config.auth.backend = AuthBackend::Mock;
    config.sessions.wayland_dirs = vec![temp.path().to_owned()];
    config.sessions.x11_dirs.clear();
    config.profile_supervisor = Some(ProfileSupervisorConfig {
        enabled: true,
        executable: "/unused".into(),
        uid: 1,
        gid: 1,
        capability_owner: "/unused".into(),
        profiles: ["one", "two"]
            .into_iter()
            .map(|name| TrustedProfileConfig {
                session: name.into(),
                path: "/must-not-open/profile.json".into(),
            })
            .collect(),
    });
    (temp, config)
}

#[test]
fn d2_startup_degrades_all_configured_profiles_without_capture() {
    let (_temp, config) = fixture();
    let directory =
        build_session_directory(&config, ProfileCaptureStartupState::RecoveryCaptureBlocked)
            .unwrap();
    let sessions = directory.list_sessions().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(directory.unavailable_profile_sessions().unwrap().len(), 2);
    for session in sessions {
        assert!(matches!(
            directory.trusted_profile_id(&session.id),
            Err(niralis_discovery::DiscoveryError::RecoveryCaptureBlocked)
        ));
        assert!(directory
            .resolve_session_launch(&session.id, &LaunchModeSelector::Traditional)
            .is_err());
    }
}

#[test]
fn d2_startup_does_not_hide_missing_session_or_healthy_profile_errors() {
    let (_temp, mut config) = fixture();
    assert!(build_session_directory(&config, ProfileCaptureStartupState::Ready).is_err());
    config.profile_supervisor.as_mut().unwrap().profiles[0].session = "absent".into();
    assert!(
        build_session_directory(&config, ProfileCaptureStartupState::RecoveryCaptureBlocked)
            .is_err()
    );
}
