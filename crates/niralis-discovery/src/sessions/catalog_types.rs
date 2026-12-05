use std::ffi::OsString;
use std::path::PathBuf;

use niralis_protocol::SessionInfo;

use super::authority::{LaunchMode, SessionCatalogAuthorityId};
use crate::DiscoveryError;

/// Opaque handle issued by one catalog snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub(super) u128);

impl SessionId {
    pub fn as_u128(self) -> u128 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionCatalogGeneration(pub(super) u64);

impl SessionCatalogGeneration {
    pub fn as_u64(self) -> u64 {
        self.0
    }

    pub(super) fn next(self) -> Result<Self, DiscoveryError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(DiscoveryError::StaleSessionSelection)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSessionLaunch {
    pub(super) profile: Option<super::profile::TrustedSessionProfile>,
    #[cfg(any(test, feature = "test-fixtures"))]
    pub(super) fixture_capture: Option<super::profile::FixtureCapture>,
    pub(super) launch_mode: LaunchMode,
    pub(super) active_authority: super::authority::ActiveCatalogAuthority,
    pub(super) authority_id: SessionCatalogAuthorityId,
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
    pub fn launch_mode(&self) -> LaunchMode {
        self.launch_mode
    }
    pub fn authority_id(&self) -> SessionCatalogAuthorityId {
        self.authority_id
    }
    pub fn lock_active_authority(
        &self,
    ) -> Result<super::authority::ActiveLaunchPermit<'_>, DiscoveryError> {
        self.active_authority
            .lock_active(self.authority_id, self.catalog_generation)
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
    pub(super) launch_spec: super::ResolvedSessionLaunchSpec,
}

impl ValidatedSessionEntry {
    pub fn launch_spec(&self) -> &super::ResolvedSessionLaunchSpec {
        &self.launch_spec
    }
}

impl PreparedSessionLaunch {
    /// Produce a pinned verity descriptor from this exact trusted-profile capture.
    /// The returned descriptor still requires transaction binding and transport.
    pub fn capture_verified_executable(
        &self,
    ) -> Result<
        crate::verified_executable::PreparedVerifiedExecutable,
        crate::verified_executable::VerifiedCaptureError,
    > {
        if self.launch_mode != LaunchMode::TrustedProfile {
            return Err(crate::verified_executable::VerifiedCaptureError::Rejected);
        }
        self.active_authority
            .ensure_active(self.authority_id, self.catalog_generation)
            .map_err(|_| crate::verified_executable::VerifiedCaptureError::Rejected)?;
        let profile = self
            .profile
            .as_ref()
            .ok_or(crate::verified_executable::VerifiedCaptureError::Rejected)?;
        let verified = super::profile::capture_verified_executable(
            profile,
            #[cfg(any(test, feature = "test-fixtures"))]
            self.fixture_capture.clone(),
        )?;
        self.active_authority
            .ensure_active(self.authority_id, self.catalog_generation)
            .map_err(|_| crate::verified_executable::VerifiedCaptureError::Rejected)?;
        Ok(crate::verified_executable::PreparedVerifiedExecutable::new(
            verified,
            self.clone(),
        ))
    }
}
