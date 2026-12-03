pub mod error;
pub mod sessions;
pub mod users;
pub mod verified_executable;

pub use error::DiscoveryError;
pub use sessions::{
    ActiveLaunchPermit, DesktopSessionDirectory, ExecutableIdentity, FileIdentity, LaunchMode,
    LaunchModeSelector, PreparedLaunchPayload, PreparedSessionLaunch, ResolvedSessionLaunch,
    ResolvedSessionLaunchSpec, SessionCatalog, SessionCatalogAuthorityId, SessionCatalogGeneration,
    SessionDirectory, SessionDiscoveryConfig, SessionId, SessionSourceTrustPolicy,
    TrustedProfileSelection, TrustedSessionProfile, ValidatedSessionEntry,
    ValidatedSessionSelection, ProfileCaptureFence, ProfileCaptureTicket, try_fence_profile_captures,
};
pub use users::{NssUserDirectory, UserDirectory, UserDiscoveryConfig};
