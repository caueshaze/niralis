//! Explicit profile preparation only. No daemon endpoint enables profile launches.
use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::authority::SessionCatalogAuthorityId;
use super::catalog::ValidatedSessionSelection;
use super::catalog_types::{
    FileIdentity, SessionCatalogGeneration, SessionId, ValidatedSessionEntry,
};
use super::identity::file_identity;
use super::profile_identity::{CaptureIdentity, CapturedFile, DigestDomain, Sha256Digest};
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
    pub(super) digest: Sha256Digest,
    pub(super) captured_identity: CaptureIdentity,
    pub(super) identity: FileIdentity,
    pub(super) path: PathBuf,
    pub(super) executable_digest: Sha256Digest,
    pub(super) executable_captured_identity: CaptureIdentity,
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
        &self.digest.bytes
    }
    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn executable_digest(&self) -> &[u8; 32] {
        &self.executable_digest.bytes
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

fn digest(bytes: &[u8], domain: DigestDomain) -> Sha256Digest {
    let tag: &[u8] = match domain {
        DigestDomain::Profile => b"niralis:i1a:profile:sha256:v1\0",
        DigestDomain::Executable => b"niralis:i1a:executable:sha256:v1\0",
    };
    let mut separated = Sha256::new();
    separated.update(tag);
    separated.update(bytes);
    Sha256Digest {
        bytes: Sha256::digest(bytes).into(),
        domain,
        domain_separated: separated.finalize().into(),
    }
}

pub(super) fn read_profile_using(
    path: &Path,
    policy: SessionSourceTrustPolicy,
    capture: impl Fn(&Path, usize, bool, std::time::Instant) -> Result<CapturedFile, DiscoveryError>
        + Send
        + 'static,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    if policy != SessionSourceTrustPolicy::RootOwned {
        return Err(DiscoveryError::UntrustedSessionSource {
            path: path.to_path_buf(),
        });
    }
    if path.as_os_str().as_bytes().len() > 4096 {
        return Err(DiscoveryError::SessionSelectionChanged);
    }
    let deadline = std::time::Instant::now() + super::profile_budget::TIME_LIMIT;
    let path = path.to_owned();
    super::profile_budget::run(deadline, move || {
        reader::read_inner(&path, capture, deadline)
    })
}

pub(super) fn read_registered(
    reg: &RegisteredTrustedProfile,
    config_policy: SessionSourceTrustPolicy,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    #[cfg(any(test, feature = "test-fixtures"))]
    if let Some(root) = reg.fixture_root.as_deref() {
        let root = root.to_owned();
        return read_profile_using(
            reg.profile.path(),
            SessionSourceTrustPolicy::RootOwned,
            move |p, m, e, d| super::profile_file::capture_fixture(&root, p, m, e, d),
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

#[path = "profile_reader.rs"]
mod reader;

/// Recapture the selected executable and retain a verity-protected descriptor.
/// This does not authorize launch; callers must bind it to the active transaction.
pub(super) fn capture_verified_executable(
    profile: &TrustedSessionProfile,
) -> Result<
    crate::verified_executable::VerifiedExecutable,
    crate::verified_executable::VerifiedCaptureError,
> {
    let selected = profile.clone();
    let deadline = std::time::Instant::now() + super::profile_budget::TIME_LIMIT;
    super::profile_budget::run_confirmed(deadline, move || {
        let capture =
            super::profile_file::capture(&selected.executable, 256 * 1024 * 1024, true, deadline)?;
        let current = CaptureIdentity::new(&capture.metadata, capture.mount_id);
        if current != selected.executable_captured_identity
            || digest(&capture.bytes, DigestDomain::Executable) != selected.executable_digest
            || !capture.intact_at(&selected.executable)
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let file = capture
            .lease
            .as_ref()
            .ok_or(DiscoveryError::SessionSelectionChanged)?
            .file()
            .try_clone()
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        let verified = crate::verified_executable::VerifiedExecutable::measure(file)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !capture.intact_at(&selected.executable) || std::time::Instant::now() >= deadline {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        Ok(verified)
    })
    .map_err(|error| match error {
        super::profile_budget::CaptureRunError::Rejected(_reason) => {
            crate::verified_executable::VerifiedCaptureError::Rejected
        }
        super::profile_budget::CaptureRunError::Indeterminate => {
            crate::verified_executable::VerifiedCaptureError::Indeterminate
        }
    })
}
