//! Explicit profile preparation only. No daemon endpoint enables profile launches.
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::identity::file_identity;
use super::{
    FileIdentity, PreparedSessionLaunch, SessionCatalog, SessionCatalogGeneration, SessionId,
    SessionSourceTrustPolicy, ValidatedSessionSelection,
};
use crate::DiscoveryError;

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
    id: String,
    version: u32,
    digest: [u8; 32],
    identity: FileIdentity,
    path: PathBuf,
    executable_digest: [u8; 32],
    executable_identity: FileIdentity,
    executable: PathBuf,
    argv: Vec<OsString>,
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
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug)]
pub struct TrustedProfileSelection {
    selection: ValidatedSessionSelection,
    profile: TrustedSessionProfile,
    policy: SessionSourceTrustPolicy,
    generation: SessionCatalogGeneration,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn read_profile(
    path: &Path,
    policy: SessionSourceTrustPolicy,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    super::trust::validate_source(path, policy, Path::new("/"))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| DiscoveryError::SessionSelectionChanged)?;
    if metadata.len() > 65536 {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let raw = fs::read(path).map_err(|_| DiscoveryError::SessionSelectionChanged)?;
    if raw.len() > 65536
        || file_identity(&metadata)
            != file_identity(
                &fs::symlink_metadata(path).map_err(|_| DiscoveryError::SessionSelectionChanged)?,
            )
    {
        return Err(DiscoveryError::SessionSelectionChanged);
    }
    let doc: ProfileDocument =
        serde_json::from_slice(&raw).map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if doc.version != 1
        || doc.id.is_empty()
        || doc.id.len() > 128
        || !doc
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || !doc.executable.is_absolute()
        || doc.argv.is_empty()
        || doc.argv.len() > 64
        || doc
            .argv
            .iter()
            .any(|a| a.len() > 4096 || a.as_bytes().contains(&0))
        || doc.argv.iter().map(|a| a.len() + 1).sum::<usize>() > 16384
        || doc.argv[0] != doc.executable.to_string_lossy()
    {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    super::trust::validate_source(&doc.executable, policy, Path::new("/"))?;
    let exe_meta =
        fs::symlink_metadata(&doc.executable).map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if exe_meta.permissions().mode() & 0o111 == 0 {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let exe = fs::read(&doc.executable).map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if file_identity(&exe_meta)
        != file_identity(
            &fs::symlink_metadata(&doc.executable)
                .map_err(|_| DiscoveryError::SessionSelectionChanged)?,
        )
    {
        return Err(DiscoveryError::SessionSelectionChanged);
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
impl SessionCatalog {
    /// Explicitly select a profile. This does not make it available to the daemon.
    pub fn select_trusted_profile(
        &self,
        session: SessionId,
        path: &Path,
    ) -> Result<TrustedProfileSelection, DiscoveryError> {
        let selection = self.select(session)?;
        let profile = read_profile(path, self.config.source_trust)?;
        Ok(TrustedProfileSelection {
            selection,
            profile,
            policy: self.config.source_trust,
            generation: self.generation,
        })
    }
    /// Revalidate the selection against this catalog and both trusted files.
    pub fn prepare_trusted_profile(
        &self,
        selection: &TrustedProfileSelection,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        if self.generation != selection.generation {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        let mut prepared = selection.selection.prepare_launch()?;
        let current = read_profile(&selection.profile.path, selection.policy)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if current != selection.profile {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        prepared.executable = current.executable.clone();
        prepared.argv = current.argv.clone();
        let metadata = fs::symlink_metadata(&prepared.executable)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        prepared.executable_identity =
            super::identity::executable_identity(&prepared.executable, &metadata);
        prepared.profile = Some(current);
        Ok(prepared)
    }
}
