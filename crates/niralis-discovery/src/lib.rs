#[cfg(all(feature = "test-fixtures", not(debug_assertions)))]
compile_error!("niralis-discovery feature `test-fixtures` is prohibited in release builds");

pub mod error;
pub mod sessions;
pub mod users;

pub use error::DiscoveryError;
pub use sessions::{
    ActiveLaunchPermit, DesktopSessionDirectory, ExecutableIdentity, FileIdentity, LaunchMode,
    LaunchModeSelector, PreparedLaunchPayload, PreparedSessionLaunch, ResolvedSessionLaunch,
    ResolvedSessionLaunchSpec, SessionCatalog, SessionCatalogAuthorityId, SessionCatalogGeneration,
    SessionDirectory, SessionDiscoveryConfig, SessionId, SessionSourceTrustPolicy,
    TrustedProfileSelection, TrustedSessionProfile, ValidatedSessionEntry,
    ValidatedSessionSelection,
};
pub use users::{NssUserDirectory, UserDirectory, UserDiscoveryConfig};
