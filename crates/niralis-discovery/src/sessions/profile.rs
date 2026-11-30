//! Explicit profile preparation only. No daemon endpoint enables profile launches.
use std::ffi::OsString;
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
    read_profile_using(path, policy, super::profile_file::capture)
}

fn read_profile_using(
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
            .any(|a| a.is_empty() || a.len() > 4096 || a.as_bytes().contains(&0))
        || doc.argv.iter().map(|a| a.len() + 1).sum::<usize>() > 16384
        || doc.argv[0] != doc.executable.to_string_lossy()
    {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let (exe, exe_meta) = capture(&doc.executable, 256 * 1024 * 1024, true)?;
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
        self.select_profile_using(session, path, self.config.source_trust, read_profile)
    }
    fn select_profile_using(
        &self,
        session: SessionId,
        path: &Path,
        policy: SessionSourceTrustPolicy,
        read: impl Fn(&Path, SessionSourceTrustPolicy) -> Result<TrustedSessionProfile, DiscoveryError>,
    ) -> Result<TrustedProfileSelection, DiscoveryError> {
        let selection = self.select(session)?;
        let profile = read(path, policy)?;
        Ok(TrustedProfileSelection {
            selection,
            profile,
            policy,
            generation: self.generation,
        })
    }
    /// Revalidate the selection against this catalog and both trusted files.
    pub fn prepare_trusted_profile(
        &self,
        selection: &TrustedProfileSelection,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.prepare_profile_using(selection, read_profile)
    }
    fn prepare_profile_using(
        &self,
        selection: &TrustedProfileSelection,
        read: impl Fn(&Path, SessionSourceTrustPolicy) -> Result<TrustedSessionProfile, DiscoveryError>,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        if self.generation != selection.generation {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        let mut prepared = selection.selection.prepare_launch()?;
        let current = read(&selection.profile.path, selection.policy)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if current != selection.profile {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        prepared.executable = current.executable.clone();
        prepared.argv = current.argv.clone();
        prepared.executable_identity = super::ExecutableIdentity {
            device: current.executable_identity.device,
            inode: current.executable_identity.inode,
            size: current.executable_identity.size,
            modified_ns: current.executable_identity.modified_ns,
            digest: current.executable_digest,
        };
        prepared.profile = Some(current);
        Ok(prepared)
    }
}

#[cfg(test)]
impl SessionCatalog {
    pub(super) fn select_profile_with_fixture(
        &self,
        session: SessionId,
        path: &Path,
        root: &Path,
    ) -> Result<TrustedProfileSelection, DiscoveryError> {
        self.select_profile_using(
            session,
            path,
            SessionSourceTrustPolicy::RootOwned,
            |path, policy| {
                read_profile_using(path, policy, |p, max, executable| {
                    super::profile_file::capture_fixture(root, p, max, executable)
                })
            },
        )
    }
    pub(super) fn prepare_profile_with_fixture(
        &self,
        selection: &TrustedProfileSelection,
        root: &Path,
    ) -> Result<PreparedSessionLaunch, DiscoveryError> {
        self.prepare_profile_using(selection, |path, policy| {
            read_profile_using(path, policy, |p, max, executable| {
                super::profile_file::capture_fixture(root, p, max, executable)
            })
        })
    }
}
