use super::{SessionCatalog, SessionId};
use crate::DiscoveryError;

/// Startup snapshot from the backend holding the process-wide capture fence.
/// Neither variant grants capture authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileCaptureStartupState {
    Ready,
    RecoveryCaptureBlocked,
}

#[derive(Debug, Clone)]
pub(super) struct UnavailableProfile {
    pub(super) session_id: SessionId,
    pub(super) configured_session: String,
}

impl SessionCatalog {
    /// Retain the configured obligation without opening either profile or executable.
    /// This is NOT a verified profile, and cannot be upgraded by reload or a query.
    pub fn retain_unavailable_profile(&mut self, session: SessionId) -> Result<(), DiscoveryError> {
        self.ensure_active()?;
        if self.profiles.len() + self.unavailable_profiles.len()
            >= super::profile_budget::MAX_PROFILES
        {
            return Err(DiscoveryError::InvalidLaunchSpec);
        }
        let entry = self
            .entries
            .iter()
            .find(|e| e.session_id == session)
            .ok_or(DiscoveryError::StaleSessionSelection)?;
        if self.profiles.iter().any(|p| p.session_id == session)
            || self
                .unavailable_profiles
                .iter()
                .any(|p| p.session_id == session)
        {
            return Err(DiscoveryError::DuplicateSessionIdentity);
        }
        self.unavailable_profiles.push(UnavailableProfile {
            session_id: session,
            configured_session: entry.launch_spec().session.id.clone(),
        });
        Ok(())
    }

    pub(super) fn ensure_profile_available(
        &self,
        session: SessionId,
    ) -> Result<(), DiscoveryError> {
        if self
            .unavailable_profiles
            .iter()
            .any(|p| p.session_id == session)
        {
            Err(DiscoveryError::RecoveryCaptureBlocked)
        } else {
            Ok(())
        }
    }

    pub(super) fn reload_unavailable_profiles(
        &self,
        entries: &[super::ValidatedSessionEntry],
    ) -> Result<Vec<UnavailableProfile>, DiscoveryError> {
        self.unavailable_profiles
            .iter()
            .map(|old| {
                let mut matches = entries
                    .iter()
                    .filter(|e| e.launch_spec().session.id == old.configured_session);
                let entry = matches
                    .next()
                    .ok_or(DiscoveryError::StaleSessionSelection)?;
                if matches.next().is_some() {
                    return Err(DiscoveryError::DuplicateSessionIdentity);
                }
                Ok(UnavailableProfile {
                    session_id: entry.session_id,
                    configured_session: old.configured_session.clone(),
                })
            })
            .collect()
    }
}
