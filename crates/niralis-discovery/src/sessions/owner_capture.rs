//! Data-only recapture request for the isolated owner. This is not launch or
//! transfer authority. The arbiter retains and revalidates catalog authority.
use super::profile_identity::CaptureIdentity;
use crate::verified_executable::VerifiedExecutable;
use crate::{DiscoveryError, LaunchMode, PreparedSessionLaunch};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRecaptureRequest {
    version: u32,
    path: PathBuf,
    identity: CaptureIdentity,
    content_digest: [u8; 32],
    #[cfg(any(test, feature = "test-fixtures"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixture_strict_root: Option<PathBuf>,
}

impl PreparedSessionLaunch {
    /// Prepare bytes, never open the executable in the launching process.
    /// Send only over the owner's inherited, byte-only bootstrap pipe.
    pub fn owner_recapture_request(&self) -> Result<OwnerRecaptureRequest, DiscoveryError> {
        if self.launch_mode != LaunchMode::TrustedProfile {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        self.active_authority
            .ensure_active(self.authority_id, self.catalog_generation)?;
        let profile = self
            .profile
            .as_ref()
            .ok_or(DiscoveryError::SessionSelectionChanged)?;
        #[cfg(any(test, feature = "test-fixtures"))]
        let fixture_strict_root = match &self.fixture_capture {
            None => None,
            Some(super::profile::FixtureCapture::Strict(root)) => Some(root.clone()),
            Some(super::profile::FixtureCapture::Permissive(_)) => {
                return Err(DiscoveryError::SessionSelectionChanged);
            }
        };
        Ok(OwnerRecaptureRequest {
            version: 1,
            path: profile.executable.clone(),
            identity: profile.executable_captured_identity.clone(),
            content_digest: profile.executable_digest.bytes,
            #[cfg(any(test, feature = "test-fixtures"))]
            fixture_strict_root,
        })
    }
}

impl OwnerRecaptureRequest {
    /// Synchronous: the owner already has a supervising process and deadline;
    /// no thread or fork may be created after entering the ownership boundary.
    pub fn capture(self, deadline: Instant) -> Result<VerifiedExecutable, DiscoveryError> {
        if self.version != 1 || Instant::now() >= deadline {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        #[cfg(any(test, feature = "test-fixtures"))]
        let capture = match &self.fixture_strict_root {
            Some(root) => super::profile_file::capture_strict_fixture(
                root,
                &self.path,
                256 * 1024 * 1024,
                true,
                deadline,
            )?,
            None => super::profile_file::capture(&self.path, 256 * 1024 * 1024, true, deadline)?,
        };
        #[cfg(not(any(test, feature = "test-fixtures")))]
        let capture = super::profile_file::capture(&self.path, 256 * 1024 * 1024, true, deadline)?;
        let identity = CaptureIdentity::new(&capture.metadata, capture.mount_id);
        let digest = super::profile::digest(
            &capture.bytes,
            super::profile_identity::DigestDomain::Executable,
        )
        .bytes;
        if identity != self.identity
            || digest != self.content_digest
            || !capture.intact_at(&self.path)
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
        let verified = VerifiedExecutable::measure(file)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !capture.intact_at(&self.path) || Instant::now() >= deadline {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        // capture and its lease/temporary duplicate die inside this process.
        Ok(verified)
    }
}
