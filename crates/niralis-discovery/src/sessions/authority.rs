use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use niralis_protocol::SessionInfo;

use super::{PreparedSessionLaunch, ResolvedSessionLaunchSpec, SessionCatalogGeneration};
use crate::DiscoveryError;

static NEXT_AUTHORITY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionCatalogAuthorityId(u128);

impl SessionCatalogAuthorityId {
    pub fn as_u128(self) -> u128 {
        self.0
    }

    pub const fn from_raw(raw: u128) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub(super) fn generate() -> Result<Self, DiscoveryError> {
        for _ in 0..2 {
            let mut bytes = [0u8; 16];
            let mut filled = 0usize;
            while filled < bytes.len() {
                let rc = unsafe {
                    libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
                };
                if rc > 0 {
                    filled += rc as usize;
                } else if rc == 0 {
                    return Err(DiscoveryError::StaleSessionSelection);
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(DiscoveryError::StaleSessionSelection);
                }
            }
            let seq = NEXT_AUTHORITY_SEQ.fetch_add(1, Ordering::Relaxed) as u128;
            let mix = seq.wrapping_mul(0x9e37_79b9_7f4a_7c15_6a09_e667_f3bc_c909);
            let value = u128::from_le_bytes(bytes) ^ mix;
            if value != 0 {
                return Ok(Self(value));
            }
        }
        Err(DiscoveryError::StaleSessionSelection)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaunchMode {
    Traditional,
    TrustedProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LaunchModeSelector {
    Traditional,
    TrustedProfile { profile_id: String },
}

impl LaunchModeSelector {
    pub fn mode(&self) -> LaunchMode {
        match self {
            Self::Traditional => LaunchMode::Traditional,
            Self::TrustedProfile { .. } => LaunchMode::TrustedProfile,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedLaunchPayload {
    Traditional {
        launch_spec: ResolvedSessionLaunchSpec,
        prepared_launch: Option<PreparedSessionLaunch>,
    },
    TrustedProfile {
        session: SessionInfo,
        prepared_launch: PreparedSessionLaunch,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSessionLaunch {
    pub mode: LaunchMode,
    pub authority_id: Option<SessionCatalogAuthorityId>,
    pub catalog_generation: Option<SessionCatalogGeneration>,
    pub payload: PreparedLaunchPayload,
}

#[derive(Debug)]
pub struct ActiveLaunchPermit<'a> {
    _guard: Option<MutexGuard<'a, ActiveCatalogAuthorityState>>,
}

impl<'a> ActiveLaunchPermit<'a> {
    pub(crate) fn unmanaged() -> Self {
        Self { _guard: None }
    }

    pub(super) fn from_guard(guard: MutexGuard<'a, ActiveCatalogAuthorityState>) -> Self {
        Self {
            _guard: Some(guard),
        }
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn unmanaged_for_test() -> Self {
        Self::unmanaged()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ActiveCatalogAuthorityState {
    pub authority_id: SessionCatalogAuthorityId,
    pub active_generation: SessionCatalogGeneration,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ActiveCatalogAuthority(Arc<Mutex<ActiveCatalogAuthorityState>>);

impl PartialEq for ActiveCatalogAuthority {
    fn eq(&self, other: &Self) -> bool {
        self.same_authority(other)
    }
}

impl Eq for ActiveCatalogAuthority {}

impl ActiveCatalogAuthority {
    pub(super) fn new(
        authority_id: SessionCatalogAuthorityId,
        active_generation: SessionCatalogGeneration,
    ) -> Self {
        Self(Arc::new(Mutex::new(ActiveCatalogAuthorityState {
            authority_id,
            active_generation,
            revoked: false,
        })))
    }

    pub(super) fn same_authority(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn lock_checked(
        &self,
        expected_authority: SessionCatalogAuthorityId,
        expected_generation: SessionCatalogGeneration,
    ) -> Result<MutexGuard<'_, ActiveCatalogAuthorityState>, DiscoveryError> {
        let guard = self
            .0
            .lock()
            .map_err(|_| DiscoveryError::StaleSessionSelection)?;
        if guard.revoked
            || guard.authority_id != expected_authority
            || guard.active_generation != expected_generation
        {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        Ok(guard)
    }

    pub(super) fn ensure_active(
        &self,
        authority_id: SessionCatalogAuthorityId,
        generation: SessionCatalogGeneration,
    ) -> Result<(), DiscoveryError> {
        self.lock_checked(authority_id, generation).map(|_| ())
    }

    pub(super) fn lock_active(
        &self,
        authority_id: SessionCatalogAuthorityId,
        generation: SessionCatalogGeneration,
    ) -> Result<ActiveLaunchPermit<'_>, DiscoveryError> {
        self.lock_checked(authority_id, generation)
            .map(ActiveLaunchPermit::from_guard)
    }

    pub(super) fn commit_reload(
        &self,
        expected_authority: SessionCatalogAuthorityId,
        expected_generation: SessionCatalogGeneration,
        next_generation: SessionCatalogGeneration,
    ) -> Result<(), DiscoveryError> {
        let mut state = self.lock_checked(expected_authority, expected_generation)?;
        state.active_generation = next_generation;
        Ok(())
    }

    pub(super) fn commit_replace(
        &self,
        expected_authority: SessionCatalogAuthorityId,
        expected_generation: SessionCatalogGeneration,
        new_authority: SessionCatalogAuthorityId,
        next_generation: SessionCatalogGeneration,
    ) -> Result<(), DiscoveryError> {
        let mut state = self.lock_checked(expected_authority, expected_generation)?;
        if new_authority == expected_authority {
            return Err(DiscoveryError::StaleSessionSelection);
        }
        state.authority_id = new_authority;
        state.active_generation = next_generation;
        Ok(())
    }

    pub(super) fn revoke(
        &self,
        expected_authority: SessionCatalogAuthorityId,
        expected_generation: SessionCatalogGeneration,
    ) -> Result<(), DiscoveryError> {
        let mut state = self.lock_checked(expected_authority, expected_generation)?;
        state.revoked = true;
        Ok(())
    }
}
