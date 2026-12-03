use niralis_protocol::SessionInfo;

use super::authority::{ActiveLaunchPermit, LaunchMode, LaunchModeSelector, ResolvedSessionLaunch};
use super::catalog::SessionCatalog;
use super::catalog_types::PreparedSessionLaunch;
use super::{ResolvedSessionLaunchSpec, SessionDirectory};
use crate::DiscoveryError;

impl SessionDirectory for SessionCatalog {
    fn configured_session_id(&self, name: &str) -> Result<Option<String>, DiscoveryError> {
        self.ensure_active()?;
        let mut matches = self
            .entries
            .iter()
            .filter(|entry| entry.launch_spec().session.id == name);
        let Some(entry) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(DiscoveryError::DuplicateSessionIdentity);
        }
        Ok(Some(entry.session.id.clone()))
    }

    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
        self.ensure_active()?;
        Ok(self.public_sessions())
    }

    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        self.ensure_active()?;
        Ok(self
            .find_unique_entry(id)?
            .map(|entry| entry.session.clone()))
    }

    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        self.ensure_active()?;
        let Some(entry) = self.find_unique_entry(id)? else {
            return Ok(None);
        };
        let selection = self.select(entry.session_id)?;
        selection.prepare_launch()?;
        self.ensure_active()?;
        Ok(Some(selection.launch_spec().clone()))
    }

    fn prepare_launch(&self, id: &str) -> Result<Option<PreparedSessionLaunch>, DiscoveryError> {
        self.ensure_active()?;
        let Some(entry) = self.find_unique_entry(id)? else {
            return Ok(None);
        };
        self.select(entry.session_id)?.prepare_launch().map(Some)
    }

    fn resolve_session_launch(
        &self,
        id: &str,
        mode: &LaunchModeSelector,
    ) -> Result<Option<ResolvedSessionLaunch>, DiscoveryError> {
        self.resolve_launch_for_mode(id, mode)
    }

    fn uses_bounded_profile_capture_limiter(&self) -> bool {
        true
    }

    fn acquire_active_launch_permit(
        &self,
        prepared: &PreparedSessionLaunch,
    ) -> Result<ActiveLaunchPermit<'_>, DiscoveryError> {
        let permit = self
            .active_authority
            .lock_active(self.authority_id, self.generation)?;
        if !self
            .active_authority
            .same_authority(&prepared.active_authority)
            || prepared.authority_id() != self.authority_id
            || prepared.catalog_generation() != self.generation
        {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.session_id == prepared.session_id())
            .ok_or(DiscoveryError::StaleSessionSelection)?;
        if entry.identity != *prepared.desktop_entry_identity()
            || entry.desktop_entry_digest != *prepared.desktop_entry_digest()
            || entry.catalog_path != prepared.desktop_entry()
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        if prepared.launch_mode() == LaunchMode::TrustedProfile || prepared.profile().is_some() {
            let profile = (prepared.launch_mode() == LaunchMode::TrustedProfile)
                .then(|| prepared.profile())
                .flatten()
                .ok_or(DiscoveryError::InvalidLaunchSpec)?;
            if !self
                .profiles
                .iter()
                .any(|reg| reg.session_id == prepared.session_id() && reg.profile == *profile)
                || prepared.executable() != profile.executable()
                || prepared.argv() != profile.argv()
                || prepared.executable_identity().digest != *profile.executable_digest()
            {
                return Err(DiscoveryError::StaleSessionSelection);
            }
        } else if prepared.executable() != entry.launch_spec().executable
            || prepared.argv() != entry.launch_spec().argv
            || prepared.executable_identity() != &entry.executable_identity
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        Ok(permit)
    }
}
