use std::ffi::OsString;
use std::path::PathBuf;

use niralis_protocol::SessionInfo;

use super::authority::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, ResolvedSessionLaunch,
    SessionCatalogAuthorityId,
};
use super::catalog::{SessionCatalog, ValidatedSessionSelection};
use super::catalog_types::{
    PreparedSessionLaunch, SessionCatalogGeneration, SessionId, ValidatedSessionEntry,
};
use super::identity::{content_digest, executable_identity, file_identity};
use super::launch;
use super::ResolvedSessionLaunchSpec;
use crate::DiscoveryError;

impl ValidatedSessionSelection {
    pub fn authority_id(&self) -> SessionCatalogAuthorityId {
        self.authority_id
    }
    pub fn generation(&self) -> SessionCatalogGeneration {
        self.generation
    }
    pub fn session(&self) -> &SessionInfo {
        &self.entry.session
    }
    pub fn launch_spec(&self) -> &ResolvedSessionLaunchSpec {
        self.entry.launch_spec()
    }
    pub fn identity(&self) -> &super::FileIdentity {
        &self.entry.identity
    }
    pub fn session_id(&self) -> SessionId {
        self.entry.session_id
    }

    pub fn prepare_launch(&self) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.prepare_launch_for_environment(Vec::new(), PathBuf::from("/"))
    }

    pub fn prepare_launch_for_environment(
        &self,
        environment: Vec<(OsString, OsString)>,
        working_directory: PathBuf,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.active_authority
            .ensure_active(self.authority_id, self.generation)?;
        if !working_directory.is_absolute() {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let raw = std::fs::read(&self.entry.catalog_path)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        let current = super::desktop_entry::parse_desktop_session(
            &self.entry.catalog_path,
            self.entry.launch_spec().session.kind,
            &self.config,
        )?
        .ok_or(DiscoveryError::SessionSelectionChanged)?;
        let metadata = std::fs::symlink_metadata(&self.entry.catalog_path)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        let identity = file_identity(&metadata);
        if identity != self.entry.identity
            || current.session.id != self.entry.launch_spec().session.id
            || content_digest(&raw) != self.entry.desktop_entry_digest
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let spec = launch::resolve(current, &self.config.exec_search_path)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        let executable_metadata = std::fs::symlink_metadata(&spec.executable)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !executable_metadata.file_type().is_file()
            || executable_metadata.file_type().is_symlink()
            || executable_identity(&spec.executable, &executable_metadata)
                != self.entry.executable_identity
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        self.active_authority
            .ensure_active(self.authority_id, self.generation)?;
        Ok(PreparedSessionLaunch {
            profile: None,
            #[cfg(any(test, feature = "test-fixtures"))]
            fixture_capture: None,
            launch_mode: LaunchMode::Traditional,
            active_authority: self.active_authority.clone(),
            authority_id: self.authority_id,
            session_id: self.entry.session_id,
            catalog_generation: self.generation,
            desktop_entry_identity: identity,
            desktop_entry_digest: content_digest(&raw),
            desktop_entry: self.entry.catalog_path.clone(),
            executable_identity: executable_identity(&spec.executable, &executable_metadata),
            executable: spec.executable,
            argv: spec.argv,
            environment,
            working_directory,
        })
    }
}

impl SessionCatalog {
    pub fn prepare_launch(
        &self,
        selection: &ValidatedSessionSelection,
    ) -> Result<ResolvedSessionLaunchSpec, DiscoveryError> {
        self.ensure_profile_available(selection.session_id())?;
        self.ensure_active()?;
        if selection.authority_id != self.authority_id || selection.generation != self.generation {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        selection.prepare_launch()?;
        self.ensure_active()?;
        Ok(selection.launch_spec().clone())
    }

    pub fn select(&self, id: SessionId) -> Result<ValidatedSessionSelection, DiscoveryError> {
        self.ensure_profile_available(id)?;
        self.ensure_active()?;
        self.entries
            .iter()
            .find(|entry| entry.session_id == id)
            .cloned()
            .map(|entry| ValidatedSessionSelection {
                entry,
                authority_id: self.authority_id,
                generation: self.generation,
                active_authority: self.active_authority.clone(),
                config: self.config.clone(),
            })
            .ok_or(DiscoveryError::StaleSessionSelection)
    }

    pub fn select_public(
        &self,
        public_id: &str,
    ) -> Result<ValidatedSessionSelection, DiscoveryError> {
        self.ensure_active()?;
        let id = self
            .find_unique_entry(public_id)?
            .ok_or(DiscoveryError::StaleSessionSelection)?
            .session_id;
        self.select(id)
    }

    pub(super) fn find_unique_entry(
        &self,
        public_id: &str,
    ) -> Result<Option<&ValidatedSessionEntry>, DiscoveryError> {
        let mut matches = self
            .entries
            .iter()
            .filter(|entry| entry.session.id == public_id);
        let Some(first) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(DiscoveryError::DuplicateSessionIdentity);
        }
        Ok(Some(first))
    }

    pub fn resolve_launch_for_mode(
        &self,
        id: &str,
        mode: &LaunchModeSelector,
    ) -> Result<Option<ResolvedSessionLaunch>, DiscoveryError> {
        self.ensure_active()?;
        let Some(entry) = self.find_unique_entry(id)? else {
            return Ok(None);
        };
        let resolved = match mode {
            LaunchModeSelector::Traditional => {
                let selection = self.select(entry.session_id)?;
                let prepared = selection.prepare_launch()?;
                ResolvedSessionLaunch {
                    mode: LaunchMode::Traditional,
                    authority_id: Some(self.authority_id),
                    catalog_generation: Some(self.generation),
                    payload: PreparedLaunchPayload::Traditional {
                        launch_spec: selection.launch_spec().clone(),
                        prepared_launch: Some(prepared),
                    },
                }
            }
            LaunchModeSelector::TrustedProfile { profile_id } => {
                let selection = self.select_trusted_profile(entry.session_id, profile_id)?;
                let prepared = self.prepare_trusted_profile(&selection)?;
                ResolvedSessionLaunch {
                    mode: LaunchMode::TrustedProfile,
                    authority_id: Some(self.authority_id),
                    catalog_generation: Some(self.generation),
                    payload: PreparedLaunchPayload::TrustedProfile {
                        session: entry.session.clone(),
                        prepared_launch: prepared,
                    },
                }
            }
        };
        self.ensure_active()?;
        Ok(Some(resolved))
    }
}
