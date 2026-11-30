use std::collections::hash_map::DefaultHasher;
use std::ffi::OsString;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use niralis_protocol::SessionInfo;

use super::desktop_entry::CanonicalSessionEntry;
use super::discovery::collect_entries;
use super::identity::{content_digest, executable_identity, file_identity};
use super::launch;
use crate::{DiscoveryError, SessionDiscoveryConfig};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Opaque handle issued by one catalog snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(u128);

impl SessionId {
    pub fn as_u128(self) -> u128 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionCatalogGeneration(u64);

impl SessionCatalogGeneration {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_ns: Option<u128>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutableIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_ns: Option<u128>,
    pub digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct PreparedSessionLaunch {
    pub(super) profile: Option<super::profile::TrustedSessionProfile>,
    pub(super) session_id: SessionId,
    pub(super) catalog_generation: SessionCatalogGeneration,
    pub(super) desktop_entry_identity: FileIdentity,
    pub(super) desktop_entry_digest: [u8; 32],
    pub(super) desktop_entry: PathBuf,
    pub(super) executable_identity: ExecutableIdentity,
    pub(super) executable: PathBuf,
    pub(super) argv: Vec<OsString>,
    pub(super) environment: Vec<(OsString, OsString)>,
    pub(super) working_directory: PathBuf,
}

impl PreparedSessionLaunch {
    pub fn profile(&self) -> Option<&super::profile::TrustedSessionProfile> {
        self.profile.as_ref()
    }
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
    pub fn catalog_generation(&self) -> SessionCatalogGeneration {
        self.catalog_generation
    }
    pub fn desktop_entry_identity(&self) -> &FileIdentity {
        &self.desktop_entry_identity
    }
    pub fn desktop_entry_digest(&self) -> &[u8; 32] {
        &self.desktop_entry_digest
    }
    pub fn desktop_entry(&self) -> &std::path::Path {
        &self.desktop_entry
    }
    pub fn executable_identity(&self) -> &ExecutableIdentity {
        &self.executable_identity
    }
    pub fn executable(&self) -> &std::path::Path {
        &self.executable
    }
    pub fn argv(&self) -> &[OsString] {
        &self.argv
    }
    pub fn environment(&self) -> &[(OsString, OsString)] {
        &self.environment
    }
    pub fn working_directory(&self) -> &std::path::Path {
        &self.working_directory
    }

    pub fn consume(self) -> (Vec<OsString>, Vec<(OsString, OsString)>, PathBuf) {
        (self.argv, self.environment, self.working_directory)
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedSessionEntry {
    pub session_id: SessionId,
    pub session: SessionInfo,
    pub source_path: PathBuf,
    pub identity: FileIdentity,
    pub desktop_entry_digest: [u8; 32],
    pub(super) executable_identity: ExecutableIdentity,
    pub(super) catalog_path: PathBuf,
    launch_spec: super::ResolvedSessionLaunchSpec,
}

impl ValidatedSessionEntry {
    pub fn launch_spec(&self) -> &super::ResolvedSessionLaunchSpec {
        &self.launch_spec
    }
}

#[derive(Debug)]
pub struct ValidatedSessionSelection {
    pub(super) entry: ValidatedSessionEntry,
    pub(super) generation: SessionCatalogGeneration,
    pub(super) config: SessionDiscoveryConfig,
}

#[derive(Debug, Clone)]
pub struct SessionCatalog {
    pub(super) generation: SessionCatalogGeneration,
    pub(super) config: SessionDiscoveryConfig,
    pub(super) entries: Vec<ValidatedSessionEntry>,
}

impl SessionCatalog {
    pub fn load(config: &SessionDiscoveryConfig) -> Result<Self, DiscoveryError> {
        let generation = SessionCatalogGeneration(NEXT_GENERATION.fetch_add(1, Ordering::Relaxed));
        let entries = collect_entries(config)?
            .into_iter()
            .filter_map(|entry| match validate_entry(entry, generation, config) {
                Ok(entry) => Some(Ok(entry)),
                Err(DiscoveryError::InvalidLaunchSpec) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            generation,
            config: config.clone(),
            entries,
        })
    }

    pub fn reload(&self, config: &SessionDiscoveryConfig) -> Result<Self, DiscoveryError> {
        Self::load(config)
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
}

fn validate_entry(
    entry: CanonicalSessionEntry,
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
