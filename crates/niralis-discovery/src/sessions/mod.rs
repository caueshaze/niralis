mod authority;
mod catalog;
mod catalog_directory;
mod catalog_types;
mod desktop_entry;
mod discovery;
mod identity;
mod launch;
mod owner_capture;
mod prepared;
mod profile;
pub use owner_capture::OwnerRecaptureRequest;
mod profile_budget;
pub use profile_budget::{try_fence_profile_captures, ProfileCaptureFence, ProfileCaptureTicket};
mod profile_catalog;
mod profile_file;
mod profile_identity;
mod profile_lease;
mod profile_path;
mod profile_read;
mod profile_security;
mod profile_signal;
mod trust;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::path::PathBuf;

use niralis_protocol::SessionInfo;

use crate::DiscoveryError;

pub use authority::{
    ActiveLaunchPermit, LaunchMode, LaunchModeSelector, PreparedLaunchPayload,
    ResolvedSessionLaunch, SessionCatalogAuthorityId,
};
pub use catalog::{SessionCatalog, ValidatedSessionSelection};
pub use catalog_types::{
    ExecutableIdentity, FileIdentity, PreparedSessionLaunch, SessionCatalogGeneration, SessionId,
    ValidatedSessionEntry,
};
pub use profile::{TrustedProfileSelection, TrustedSessionProfile};

mod profile_availability;
pub use profile_availability::ProfileCaptureStartupState;

pub trait SessionDirectory: Send + Sync {
    fn unavailable_profile_sessions(&self) -> Result<Vec<String>, DiscoveryError> {
        Ok(Vec::new())
    }
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError>;

    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError>;

    /// Resolve a configured symbolic name to a public catalog ID.
    fn configured_session_id(&self, name: &str) -> Result<Option<String>, DiscoveryError> {
        Ok(self.find_session(name)?.map(|session| session.id))
    }

    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError>;

    fn prepare_launch(&self, _id: &str) -> Result<Option<PreparedSessionLaunch>, DiscoveryError> {
        Ok(None)
    }

    fn resolve_session_launch(
        &self,
        id: &str,
        mode: &LaunchModeSelector,
    ) -> Result<Option<ResolvedSessionLaunch>, DiscoveryError> {
        if !matches!(mode, LaunchModeSelector::Traditional) {
            return Err(DiscoveryError::InvalidLaunchSpec);
        }
        let Some(launch_spec) = self.resolve_launch_spec(id)? else {
            return Ok(None);
        };
        let prepared_launch = self.prepare_launch(id)?;
        if prepared_launch.as_ref().is_some_and(|plan| {
            plan.launch_mode() != LaunchMode::Traditional || plan.profile().is_some()
        }) {
            return Err(DiscoveryError::InvalidLaunchSpec);
        }
        let authority_id = prepared_launch.as_ref().map(|plan| plan.authority_id());
        let catalog_generation = prepared_launch
            .as_ref()
            .map(|plan| plan.catalog_generation());
        Ok(Some(ResolvedSessionLaunch {
            mode: LaunchMode::Traditional,
            authority_id,
            catalog_generation,
            payload: PreparedLaunchPayload::Traditional {
                launch_spec,
                prepared_launch,
            },
        }))
    }

    fn uses_bounded_profile_capture_limiter(&self) -> bool {
        false
    }

    fn acquire_active_launch_permit(
        &self,
        prepared: &PreparedSessionLaunch,
    ) -> Result<ActiveLaunchPermit<'_>, DiscoveryError> {
        if prepared.launch_mode() == LaunchMode::TrustedProfile || prepared.profile().is_some() {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        Ok(ActiveLaunchPermit::unmanaged())
    }

    fn trusted_profile_id(&self, _id: &str) -> Result<Option<String>, DiscoveryError> {
        Ok(None)
    }
}

impl<T> SessionDirectory for Box<T>
where
    T: SessionDirectory + ?Sized,
{
    fn unavailable_profile_sessions(&self) -> Result<Vec<String>, DiscoveryError> {
        (**self).unavailable_profile_sessions()
    }

    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
        (**self).list_sessions()
    }

    fn configured_session_id(&self, name: &str) -> Result<Option<String>, DiscoveryError> {
        (**self).configured_session_id(name)
    }

    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        (**self).find_session(id)
    }

    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        (**self).resolve_launch_spec(id)
    }

    fn prepare_launch(&self, id: &str) -> Result<Option<PreparedSessionLaunch>, DiscoveryError> {
        (**self).prepare_launch(id)
    }

    fn resolve_session_launch(
        &self,
        id: &str,
        mode: &LaunchModeSelector,
    ) -> Result<Option<ResolvedSessionLaunch>, DiscoveryError> {
        (**self).resolve_session_launch(id, mode)
    }

    fn uses_bounded_profile_capture_limiter(&self) -> bool {
        (**self).uses_bounded_profile_capture_limiter()
    }

    fn acquire_active_launch_permit(
        &self,
        prepared: &PreparedSessionLaunch,
    ) -> Result<ActiveLaunchPermit<'_>, DiscoveryError> {
        (**self).acquire_active_launch_permit(prepared)
    }

    fn trusted_profile_id(&self, id: &str) -> Result<Option<String>, DiscoveryError> {
        (**self).trusted_profile_id(id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSourceTrustPolicy {
    Permissive,
    RootOwned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSessionLaunchSpec {
    pub session: SessionInfo,
    pub source_path: PathBuf,
    pub executable: PathBuf,
    pub argv: Vec<OsString>,
}

#[derive(Debug, Clone)]
pub struct SessionDiscoveryConfig {
    pub wayland_dirs: Vec<PathBuf>,
    pub include_x11: bool,
    pub x11_dirs: Vec<PathBuf>,
    pub exec_search_path: Vec<PathBuf>,
    pub source_trust: SessionSourceTrustPolicy,
}

impl Default for SessionDiscoveryConfig {
    fn default() -> Self {
        Self {
            wayland_dirs: vec![PathBuf::from("/usr/share/wayland-sessions")],
            include_x11: false,
            x11_dirs: vec![PathBuf::from("/usr/share/xsessions")],
            exec_search_path: vec![
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/usr/local/sbin"),
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/sbin"),
            ],
            source_trust: SessionSourceTrustPolicy::RootOwned,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DesktopSessionDirectory {
    config: SessionDiscoveryConfig,
}

impl DesktopSessionDirectory {
    pub fn new(config: SessionDiscoveryConfig) -> Self {
        Self { config }
    }

    pub fn load_catalog(&self) -> Result<SessionCatalog, DiscoveryError> {
        SessionCatalog::load(&self.config)
    }
}

impl SessionDirectory for DesktopSessionDirectory {
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
        discovery::list_sessions(&self.config)
    }

    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        Ok(discovery::find_entry(&self.config, id)?.map(|entry| entry.session))
    }

    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        discovery::find_entry(&self.config, id)?
            .map(|entry| launch::resolve(entry, &self.config.exec_search_path))
            .transpose()
    }
}
