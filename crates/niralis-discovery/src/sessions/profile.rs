//! Explicit profile preparation only. No daemon endpoint enables profile launches.
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::authority::SessionCatalogAuthorityId;
use super::catalog::ValidatedSessionSelection;
use super::catalog_types::{
    FileIdentity, SessionCatalogGeneration, SessionId, ValidatedSessionEntry,
};
use super::identity::file_identity;
use crate::{DiscoveryError, SessionDiscoveryConfig, SessionSourceTrustPolicy};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileDocument {
    version: u32,
    id: String,
    executable: PathBuf,
    argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedSessionProfile {
    pub(super) id: String,
    pub(super) version: u32,
    pub(super) digest: [u8; 32],
    pub(super) identity: FileIdentity,
    pub(super) path: PathBuf,
    pub(super) executable_digest: [u8; 32],
    pub(super) executable_identity: FileIdentity,
    pub(super) executable: PathBuf,
    pub(super) argv: Vec<OsString>,
}

impl TrustedSessionProfile {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn executable_digest(&self) -> &[u8; 32] {
        &self.executable_digest
    }
    pub fn executable_identity(&self) -> &FileIdentity {
        &self.executable_identity
    }
    pub fn executable(&self) -> &Path {
        &self.executable
    }
    pub fn argv(&self) -> &[OsString] {
        &self.argv
    }
}

#[derive(Debug)]
pub struct TrustedProfileSelection {
    pub(super) selection: ValidatedSessionSelection,
    pub(super) profile: TrustedSessionProfile,
    pub(super) policy: SessionSourceTrustPolicy,
    pub(super) authority_id: SessionCatalogAuthorityId,
    pub(super) generation: SessionCatalogGeneration,
    #[cfg(any(test, feature = "test-fixtures"))]
    pub(super) fixture_root: Option<PathBuf>,
}

impl TrustedProfileSelection {
    pub fn authority_id(&self) -> SessionCatalogAuthorityId {
        self.authority_id
    }
    pub fn generation(&self) -> SessionCatalogGeneration {
        self.generation
    }
    pub fn session_id(&self) -> SessionId {
        self.selection.session_id()
    }
    pub fn profile(&self) -> &TrustedSessionProfile {
        &self.profile
    }
}

#[derive(Debug, Clone)]
pub(super) struct RegisteredTrustedProfile {
    pub session_id: SessionId,
    pub desktop_source_path: PathBuf,
    pub desktop_session_name: String,
    pub profile: TrustedSessionProfile,
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fixture_root: Option<PathBuf>,
}

pub(super) fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(super) fn read_profile_using(
    path: &Path,
    policy: SessionSourceTrustPolicy,
    capture: impl Fn(&Path, usize, bool) -> Result<(Vec<u8>, std::fs::Metadata), DiscoveryError>,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    if policy != SessionSourceTrustPolicy::RootOwned {
        return Err(DiscoveryError::UntrustedSessionSource {
            path: path.to_path_buf(),
        });
    }
    let (raw, metadata) = capture(path, 65536, false)?;
    let doc: ProfileDocument =
        serde_json::from_slice(&raw).map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if doc.version != 1
        || !is_valid_profile_id(&doc.id)
        || !doc.executable.is_absolute()
        || doc.argv.is_empty()
        || doc.argv.len() > 64
        || doc
            .argv
            .iter()
            .any(|a| a.is_empty() || a.len() > 4096 || a.as_bytes().contains(&0))
        || doc.argv.iter().map(|a| a.len() + 1).sum::<usize>() > 16384
        || doc.argv[0] != doc.executable.to_string_lossy()
    {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let (exe, exe_meta) = capture(&doc.executable, 256 * 1024 * 1024, true)?;
    if exe.is_empty() {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    Ok(TrustedSessionProfile {
        id: doc.id,
        version: doc.version,
        digest: digest(&raw),
        identity: file_identity(&metadata),
        path: path.to_path_buf(),
        executable_digest: digest(&exe),
        executable_identity: file_identity(&exe_meta),
        executable: doc.executable,
        argv: doc.argv.into_iter().map(OsString::from).collect(),
    })
}

pub(super) fn read_registered(
    reg: &RegisteredTrustedProfile,
    config_policy: SessionSourceTrustPolicy,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    #[cfg(any(test, feature = "test-fixtures"))]
    if let Some(root) = reg.fixture_root.as_deref() {
        return read_profile_using(
            reg.profile.path(),
            SessionSourceTrustPolicy::RootOwned,
            |p, m, e| super::profile_file::capture_fixture(root, p, m, e),
        );
    }
    read_profile_using(
        reg.profile.path(),
        config_policy,
        super::profile_file::capture,
    )
}

pub(super) fn reload_registered_profiles(
    previous: &[RegisteredTrustedProfile],
    entries: &[ValidatedSessionEntry],
    config: &SessionDiscoveryConfig,
) -> Result<Vec<RegisteredTrustedProfile>, DiscoveryError> {
    let mut reloaded = Vec::new();
    let mut seen_ids = HashSet::new();
    for reg in previous {
        let Some(entry) = entries.iter().find(|entry| {
            entry.source_path == reg.desktop_source_path
                && entry.launch_spec().session.id == reg.desktop_session_name
        }) else {
            continue;
        };
        match read_registered(reg, config.source_trust) {
            Ok(profile) => {
                if !seen_ids.insert(profile.id.clone()) {
                    return Err(DiscoveryError::DuplicateSessionIdentity);
                }
                reloaded.push(RegisteredTrustedProfile {
                    session_id: entry.session_id,
                    desktop_source_path: entry.source_path.clone(),
                    desktop_session_name: entry.launch_spec().session.id.clone(),
                    profile,
                    #[cfg(any(test, feature = "test-fixtures"))]
                    fixture_root: reg.fixture_root.clone(),
                });
            }
            Err(DiscoveryError::InvalidLaunchSpec | DiscoveryError::SessionSelectionChanged) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(reloaded)
}
