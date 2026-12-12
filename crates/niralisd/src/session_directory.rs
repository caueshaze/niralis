use crate::config::{AuthBackend, Config};
use niralis_discovery::{SessionDirectory, SessionDiscoveryConfig, SessionSourceTrustPolicy};
type MainResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub fn build_session_directory(
    config: &Config,
    capture: niralis_discovery::ProfileCaptureStartupState,
) -> MainResult<Box<dyn SessionDirectory>> {
    let directory = niralis_discovery::DesktopSessionDirectory::new(SessionDiscoveryConfig {
        wayland_dirs: config.sessions.wayland_dirs.clone(),
        include_x11: config.sessions.include_x11,
        x11_dirs: config.sessions.x11_dirs.clone(),
        exec_search_path: config.sessions.exec_search_path.clone(),
        source_trust: if matches!(config.auth.backend, AuthBackend::Pam) {
            SessionSourceTrustPolicy::RootOwned
        } else {
            SessionSourceTrustPolicy::Permissive
        },
    });
    let mut catalog = directory.load_catalog()?;
    if let Some(supervisor) = config.profile_supervisor.as_ref().filter(|s| s.enabled) {
        for profile in &supervisor.profiles {
            // profile.session is the stable configured desktop-entry name
            // (e.g. "niri"); the catalog's public ids are randomized
            // per-load SessionIds and must be resolved through it.
            let session_id = catalog
                .session_id_for_configured_name(&profile.session)
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "configured profile session '{}' is ambiguous: {error}",
                            profile.session
                        ),
                    )
                })?
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("configured profile session '{}' not found", profile.session),
                    )
                })?;
            match capture {
                niralis_discovery::ProfileCaptureStartupState::Ready => {
                    catalog.register_trusted_profile(session_id, &profile.path)?;
                }
                niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked => {
                    catalog.retain_unavailable_profile(session_id)?
                }
            }
        }
    }
    Ok(Box::new(catalog))
}

#[cfg(test)]
#[path = "session_directory_tests.rs"]
mod tests;
