use std::ffi::OsString;
use std::path::PathBuf;

use super::catalog::{
    SessionCatalog, SessionCatalogGeneration, SessionId, ValidatedSessionSelection,
};
use super::identity::{content_digest, executable_identity, file_identity};
use super::launch;
use super::{PreparedSessionLaunch, ResolvedSessionLaunchSpec, SessionDirectory};
use crate::DiscoveryError;
use niralis_protocol::SessionInfo;

impl ValidatedSessionSelection {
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
        Ok(PreparedSessionLaunch {
            profile: None,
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
        if selection.generation != self.generation {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        selection.prepare_launch()?;
        Ok(selection.launch_spec().clone())
    }

    pub fn select(&self, id: SessionId) -> Result<ValidatedSessionSelection, DiscoveryError> {
        self.entries
            .iter()
            .find(|entry| entry.session_id == id)
            .cloned()
            .map(|entry| ValidatedSessionSelection {
                entry,
                generation: self.generation,
                config: self.config.clone(),
            })
            .ok_or(DiscoveryError::StaleSessionSelection)
    }

    pub fn select_public(
        &self,
        public_id: &str,
    ) -> Result<ValidatedSessionSelection, DiscoveryError> {
        let id = self
            .entries
            .iter()
            .find(|entry| entry.session.id == public_id)
            .map(|entry| entry.session_id)
            .ok_or(DiscoveryError::StaleSessionSelection)?;
        self.select(id)
    }
}

impl SessionDirectory for SessionCatalog {
    fn configured_session_id(&self, name: &str) -> Result<Option<String>, DiscoveryError> {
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
        Ok(self.public_sessions())
    }
    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        Ok(self
            .entries
            .iter()
            .find(|entry| entry.session.id == id)
            .map(|entry| entry.session.clone()))
    }
    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        let Some(entry) = self.entries.iter().find(|entry| entry.session.id == id) else {
            return Ok(None);
        };
        let selection = self.select(entry.session_id)?;
        selection.prepare_launch()?;
        Ok(Some(selection.launch_spec().clone()))
    }
    fn prepare_launch(&self, id: &str) -> Result<Option<PreparedSessionLaunch>, DiscoveryError> {
        let Some(entry) = self.entries.iter().find(|entry| entry.session.id == id) else {
            return Ok(None);
        };
        self.select(entry.session_id)?.prepare_launch().map(Some)
    }
}
