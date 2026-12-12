use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use niralis_protocol::SessionInfo;

use super::authority::{ActiveCatalogAuthority, SessionCatalogAuthorityId};
use super::catalog_types::{SessionCatalogGeneration, SessionId, ValidatedSessionEntry};
use super::desktop_entry::CanonicalSessionEntry;
use super::discovery::collect_entries;
use super::identity::{content_digest, executable_identity, file_identity};
use super::launch;
use crate::{DiscoveryError, SessionDiscoveryConfig};

#[derive(Debug)]
pub struct ValidatedSessionSelection {
    pub(super) entry: ValidatedSessionEntry,
    pub(super) authority_id: SessionCatalogAuthorityId,
    pub(super) generation: SessionCatalogGeneration,
    pub(super) active_authority: ActiveCatalogAuthority,
    pub(super) config: SessionDiscoveryConfig,
}

#[derive(Debug, Clone)]
pub struct SessionCatalog {
    pub(super) authority_id: SessionCatalogAuthorityId,
    pub(super) generation: SessionCatalogGeneration,
    pub(super) active_authority: ActiveCatalogAuthority,
    pub(super) config: SessionDiscoveryConfig,
    pub(super) entries: Vec<ValidatedSessionEntry>,
    pub(super) unavailable_profiles: Vec<super::profile_availability::UnavailableProfile>,
    pub(super) profiles: Vec<super::profile::RegisteredTrustedProfile>,
}

impl SessionCatalog {
    pub fn load(config: &SessionDiscoveryConfig) -> Result<Self, DiscoveryError> {
        let authority_id = SessionCatalogAuthorityId::generate()?;
        let generation = SessionCatalogGeneration(1);
        let active_authority = ActiveCatalogAuthority::new(authority_id, generation);
        let entries = load_entries(authority_id, generation, config)?;
        Ok(Self {
            authority_id,
            generation,
            active_authority,
            config: config.clone(),
            entries,
            profiles: Vec::new(),
            unavailable_profiles: Vec::new(),
        })
    }

    pub fn reload(&self, config: &SessionDiscoveryConfig) -> Result<Self, DiscoveryError> {
        self.ensure_active()?;
        let next_generation = self.generation.next()?;
        let entries = load_entries(self.authority_id, next_generation, config)?;
        let unavailable_profiles = self.reload_unavailable_profiles(&entries)?;
        let profiles =
            super::profile::reload_registered_profiles(&self.profiles, &entries, config)?;
        self.active_authority
            .commit_reload(self.authority_id, self.generation, next_generation)?;
        Ok(Self {
            authority_id: self.authority_id,
            generation: next_generation,
            active_authority: self.active_authority.clone(),
            config: config.clone(),
            entries,
            profiles,
            unavailable_profiles,
        })
    }

    pub fn replace_authority(
        &self,
        config: &SessionDiscoveryConfig,
    ) -> Result<Self, DiscoveryError> {
        self.ensure_active()?;
        let new_authority_id = SessionCatalogAuthorityId::generate()?;
        let next_generation = SessionCatalogGeneration(1);
        let entries = load_entries(new_authority_id, next_generation, config)?;
        let unavailable_profiles = self.reload_unavailable_profiles(&entries)?;
        let profiles =
            super::profile::reload_registered_profiles(&self.profiles, &entries, config)?;
        self.active_authority.commit_replace(
            self.authority_id,
            self.generation,
            new_authority_id,
            next_generation,
        )?;
        Ok(Self {
            authority_id: new_authority_id,
            generation: next_generation,
            active_authority: self.active_authority.clone(),
            config: config.clone(),
            entries,
            profiles,
            unavailable_profiles,
        })
    }

    pub fn revoke_authority(&self) -> Result<(), DiscoveryError> {
        self.active_authority
            .revoke(self.authority_id, self.generation)
    }

    pub fn authority_id(&self) -> SessionCatalogAuthorityId {
        self.authority_id
    }

    pub fn generation(&self) -> SessionCatalogGeneration {
        self.generation
    }

    pub fn entries(&self) -> &[ValidatedSessionEntry] {
        &self.entries
    }

    pub fn public_sessions(&self) -> Vec<SessionInfo> {
        self.entries.iter().map(|e| e.session.clone()).collect()
    }

    pub(super) fn ensure_active(&self) -> Result<(), DiscoveryError> {
        self.active_authority
            .ensure_active(self.authority_id, self.generation)
    }
}

fn load_entries(
    authority_id: SessionCatalogAuthorityId,
    generation: SessionCatalogGeneration,
    config: &SessionDiscoveryConfig,
) -> Result<Vec<ValidatedSessionEntry>, DiscoveryError> {
    collect_entries(config)?
        .into_iter()
        .filter_map(
            |entry| match validate_entry(entry, authority_id, generation, config) {
                Ok(entry) => Some(Ok(entry)),
                Err(DiscoveryError::InvalidLaunchSpec) => None,
                Err(error) => Some(Err(error)),
            },
        )
        .collect()
}

fn validate_entry(
    entry: CanonicalSessionEntry,
    authority_id: SessionCatalogAuthorityId,
    generation: SessionCatalogGeneration,
    config: &SessionDiscoveryConfig,
) -> Result<ValidatedSessionEntry, DiscoveryError> {
    let metadata = std::fs::symlink_metadata(&entry.catalog_path).map_err(|_| {
        DiscoveryError::UntrustedSessionSource {
            path: entry.catalog_path.clone(),
        }
    })?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(DiscoveryError::UntrustedSessionSource {
            path: entry.catalog_path,
        });
    }
    let identity = file_identity(&metadata);
    let raw =
        std::fs::read(&entry.catalog_path).map_err(|_| DiscoveryError::SessionSelectionChanged)?;
    let mut first = DefaultHasher::new();
    entry.source_path.hash(&mut first);
    identity.hash(&mut first);
    authority_id.as_u128().hash(&mut first);
    generation.0.hash(&mut first);
    let mut second = DefaultHasher::new();
    entry.session.id.hash(&mut second);
    entry.exec.hash(&mut second);
    identity.hash(&mut second);
    let id = SessionId(((first.finish() as u128) << 64) | second.finish() as u128);
    let catalog_path = entry.catalog_path.clone();
    let launch_spec = launch::resolve(entry, &config.exec_search_path)?;
    let executable_metadata = std::fs::symlink_metadata(&launch_spec.executable)
        .map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if !executable_metadata.file_type().is_file() || executable_metadata.file_type().is_symlink() {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let mut public_session = launch_spec.session.clone();
    public_session.id = format!("{:032x}", id.0);
    Ok(ValidatedSessionEntry {
        session: public_session,
        source_path: launch_spec.source_path.clone(),
        session_id: id,
        identity,
        desktop_entry_digest: content_digest(&raw),
        executable_identity: executable_identity(&launch_spec.executable, &executable_metadata),
        catalog_path,
        launch_spec,
    })
}
