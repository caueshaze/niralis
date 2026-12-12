use std::path::Path;

use super::authority::LaunchMode;
use super::catalog::SessionCatalog;
use super::catalog_types::{ExecutableIdentity, PreparedSessionLaunch, SessionId};
#[cfg(any(test, feature = "test-fixtures"))]
use super::profile::FixtureCapture;
use super::profile::{
    is_valid_profile_id, read_profile_using, read_registered, RegisteredTrustedProfile,
    TrustedProfileSelection, TrustedSessionProfile,
};
use crate::{DiscoveryError, SessionSourceTrustPolicy};

impl SessionCatalog {
    pub fn register_trusted_profile(
        &mut self,
        session: SessionId,
        path: &Path,
    ) -> Result<String, DiscoveryError> {
        self.ensure_profile_available(session)?;
        if self.profiles.len() >= super::profile_budget::MAX_PROFILES {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let policy = self.config.source_trust;
        let profile = read_profile_using(path, policy, super::profile_file::capture)?;
        self.insert_registered_profile(
            session,
            profile,
            #[cfg(any(test, feature = "test-fixtures"))]
            None,
        )
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn register_trusted_profile_with_fixture(
        &mut self,
        session: SessionId,
        path: &Path,
        root: &Path,
    ) -> Result<String, DiscoveryError> {
        self.ensure_profile_available(session)?;
        if self.profiles.len() >= super::profile_budget::MAX_PROFILES {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let root = root.to_owned();
        let worker_root = root.clone();
        let profile = read_profile_using(
            path,
            SessionSourceTrustPolicy::RootOwned,
            move |p, m, e, d| super::profile_file::capture_fixture(&worker_root, p, m, e, d),
        )?;
        self.insert_registered_profile(session, profile, Some(FixtureCapture::Permissive(root)))
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn register_trusted_profile_with_strict_fixture(
        &mut self,
        session: SessionId,
        path: &Path,
        root: &Path,
    ) -> Result<String, DiscoveryError> {
        self.ensure_profile_available(session)?;
        if self.profiles.len() >= super::profile_budget::MAX_PROFILES {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let root = root.to_owned();
        let worker_root = root.clone();
        let profile = read_profile_using(
            path,
            SessionSourceTrustPolicy::RootOwned,
            move |p, m, e, d| super::profile_file::capture_strict_fixture(&worker_root, p, m, e, d),
        )?;
        self.insert_registered_profile(session, profile, Some(FixtureCapture::Strict(root)))
    }

    fn insert_registered_profile(
        &mut self,
        session: SessionId,
        profile: TrustedSessionProfile,
        #[cfg(any(test, feature = "test-fixtures"))] fixture_capture: Option<FixtureCapture>,
    ) -> Result<String, DiscoveryError> {
        self.ensure_active()?;
        self.ensure_profile_available(session)?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.session_id == session)
            .ok_or(DiscoveryError::StaleSessionSelection)?;
        if self.profiles.len() >= super::profile_budget::MAX_PROFILES {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        if self.profiles.iter().any(|p| p.profile.id() == profile.id()) {
            return Err(DiscoveryError::DuplicateSessionIdentity);
        }
        let id = profile.id.clone();
        self.profiles.push(RegisteredTrustedProfile {
            session_id: session,
            desktop_source_path: entry.source_path.clone(),
            desktop_session_name: entry.launch_spec().session.id.clone(),
            profile,
            #[cfg(any(test, feature = "test-fixtures"))]
            fixture_capture,
        });
        Ok(id)
    }

    pub fn select_trusted_profile(
        &self,
        session: SessionId,
        profile_id: &str,
    ) -> Result<TrustedProfileSelection, DiscoveryError> {
        self.ensure_active()?;
        let selection = self.select(session)?;
        if !is_valid_profile_id(profile_id) {
            return Err(DiscoveryError::InvalidLaunchSpec);
        }
        let mut matches = self
            .profiles
            .iter()
            .filter(|reg| reg.profile.id() == profile_id);
        let reg = matches.next().ok_or(DiscoveryError::InvalidLaunchSpec)?;
        if matches.next().is_some() {
            return Err(DiscoveryError::DuplicateSessionIdentity);
        }
        if reg.session_id != session {
            return Err(DiscoveryError::InvalidLaunchSpec);
        }
        let current = read_registered(reg, self.config.source_trust)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if current != reg.profile {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        self.ensure_active()?;
        #[cfg(any(test, feature = "test-fixtures"))]
        let policy = if reg.fixture_capture.is_some() {
            SessionSourceTrustPolicy::RootOwned
        } else {
            self.config.source_trust
        };
        #[cfg(not(any(test, feature = "test-fixtures")))]
        let policy = self.config.source_trust;
        Ok(TrustedProfileSelection {
            selection,
            profile: current,
            policy,
            authority_id: self.authority_id,
            generation: self.generation,
            #[cfg(any(test, feature = "test-fixtures"))]
            fixture_capture: reg.fixture_capture.clone(),
        })
    }

    pub fn prepare_trusted_profile(
        &self,
        selection: &TrustedProfileSelection,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.prepare_profile_using(selection, |path, policy| {
            #[cfg(any(test, feature = "test-fixtures"))]
            if let Some(fixture) = selection.fixture_capture.clone() {
                return read_profile_using(path, policy, move |p, m, e, d| match &fixture {
                    FixtureCapture::Permissive(root) => {
                        super::profile_file::capture_fixture(root, p, m, e, d)
                    }
                    FixtureCapture::Strict(root) => {
                        super::profile_file::capture_strict_fixture(root, p, m, e, d)
                    }
                });
            }
            read_profile_using(path, policy, super::profile_file::capture)
        })
    }

    fn prepare_profile_using(
        &self,
        selection: &TrustedProfileSelection,
        read: impl FnOnce(
            &Path,
            SessionSourceTrustPolicy,
        ) -> Result<TrustedSessionProfile, DiscoveryError>,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.ensure_active()?;
        if self.authority_id != selection.authority_id || self.generation != selection.generation {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        let reg = self
            .profiles
            .iter()
            .find(|reg| {
                reg.session_id == selection.selection.session_id()
                    && reg.profile.id() == selection.profile.id()
            })
            .ok_or(DiscoveryError::StaleSessionSelection)?;
        let mut prepared = selection.selection.prepare_launch()?;
        let current = read(selection.profile.path(), selection.policy)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if current != selection.profile || current != reg.profile {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        self.ensure_active()?;
        prepared.launch_mode = LaunchMode::TrustedProfile;
        prepared.authority_id = self.authority_id;
        prepared.executable = current.executable.clone();
        prepared.argv = current.argv.clone();
        prepared.executable_identity = ExecutableIdentity {
            device: current.executable_identity.device,
            inode: current.executable_identity.inode,
            size: current.executable_identity.size,
            modified_ns: current.executable_identity.modified_ns,
            digest: current.executable_digest.bytes,
        };
        prepared.profile = Some(current);
        #[cfg(any(test, feature = "test-fixtures"))]
        {
            prepared.fixture_capture = selection.fixture_capture.clone();
        }
        Ok(prepared)
    }

    #[cfg(test)]
    pub(super) fn prepare_profile_with_barrier(
        &self,
        selection: &TrustedProfileSelection,
        on_read: impl FnOnce(),
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.prepare_profile_using(selection, |path, policy| {
            let Some(FixtureCapture::Permissive(root) | FixtureCapture::Strict(root)) =
                selection.fixture_capture.clone()
            else {
                panic!("test barrier uses fixture root");
            };
            let profile = read_profile_using(path, policy, move |p, m, e, d| {
                super::profile_file::capture_fixture(&root, p, m, e, d)
            })?;
            on_read();
            Ok(profile)
        })
    }
}
