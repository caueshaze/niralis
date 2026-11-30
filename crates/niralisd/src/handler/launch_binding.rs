use niralis_discovery::{ExecutableIdentity, FileIdentity, LaunchMode, PreparedSessionLaunch};
use niralis_session::{LoginRequestBinding, SessionPlanDigestAlgorithm};

pub(crate) const LAUNCH_BINDING_CONTRACT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchBindingContext {
    pub(crate) attempt_id: u64,
    pub(crate) seat_generation: Option<u64>,
    pub(crate) lifecycle_id: Option<String>,
    pub(crate) public_session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedProfileBinding {
    pub(crate) profile_id: String,
    pub(crate) profile_version: u32,
    pub(crate) digest_algorithm: SessionPlanDigestAlgorithm,
    pub(crate) profile_path: Vec<u8>,
    pub(crate) profile_identity: FileIdentity,
    pub(crate) profile_digest: [u8; 32],
    pub(crate) executable_identity: ExecutableIdentity,
    pub(crate) executable: Vec<u8>,
    pub(crate) executable_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchBinding {
    pub(crate) contract_version: u32,
    pub(crate) connection_id: String,
    pub(crate) connection_epoch: u64,
    pub(crate) request_id: u64,
    pub(crate) seat: String,
    pub(crate) attempt_id: u64,
    pub(crate) seat_generation: Option<u64>,
    pub(crate) lifecycle_id: Option<String>,
    pub(crate) mode: LaunchMode,
    pub(crate) authority_id: u128,
    pub(crate) catalog_generation: u64,
    pub(crate) session_id: u128,
    pub(crate) public_session_id: String,
    pub(crate) desktop_entry_identity: FileIdentity,
    pub(crate) desktop_entry_digest: [u8; 32],
    pub(crate) desktop_entry_path: Vec<u8>,
    pub(crate) executable_identity: ExecutableIdentity,
    pub(crate) executable: Vec<u8>,
    pub(crate) argv: Vec<Vec<u8>>,
    pub(crate) profile: Option<TrustedProfileBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsumedLaunchBinding(LaunchBinding);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchBindingError {
    TransactionNotActive,
    DuplicateBinding,
    UnboundTransaction,
    DuplicateConsumption,
    StaleAuthority,
    InvalidContract,
    IdentityMismatch,
}

impl ConsumedLaunchBinding {
    pub(super) fn from_binding(binding: LaunchBinding) -> Self {
        Self(binding)
    }

    pub(crate) fn mode(&self) -> LaunchMode {
        self.0.mode
    }

    pub(crate) fn binding(&self) -> &LaunchBinding {
        &self.0
    }

    pub(crate) fn matches_attempt(
        &self,
        launch: &PreparedSessionLaunch,
        attempt_id: u64,
        connection: Option<&LoginRequestBinding>,
        context: &LaunchBindingContext,
    ) -> bool {
        let Some(connection) = connection else {
            return false;
        };
        if self.0.validate_contract().is_err() {
            return false;
        }
        if context.attempt_id != attempt_id {
            return false;
        }
        LaunchBinding::from_prepared(connection, context, launch)
            .map(|expected| expected == self.0)
            .unwrap_or(false)
    }
}

impl LaunchBinding {
    pub(crate) fn from_prepared(
        binding: &LoginRequestBinding,
        context: &LaunchBindingContext,
        launch: &PreparedSessionLaunch,
    ) -> Result<Self, LaunchBindingError> {
        let profile = match (launch.launch_mode(), launch.profile()) {
            (LaunchMode::TrustedProfile, Some(profile)) => {
                if profile.executable() != launch.executable()
                    || profile.argv() != launch.argv()
                    || *profile.executable_digest() != launch.executable_identity().digest
                {
                    return Err(LaunchBindingError::InvalidContract);
                }
                Some(TrustedProfileBinding {
                    profile_id: profile.id().to_owned(),
                    profile_version: profile.version(),
                    digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
                    profile_path: os_bytes(profile.path().as_os_str()),
                    profile_identity: profile.identity().clone(),
                    profile_digest: *profile.digest(),
                    executable_identity: launch.executable_identity().clone(),
                    executable: os_bytes(profile.executable().as_os_str()),
                    executable_digest: *profile.executable_digest(),
                })
            }
            (LaunchMode::Traditional, None) => None,
            _ => return Err(LaunchBindingError::InvalidContract),
        };
        let built = Self {
            contract_version: LAUNCH_BINDING_CONTRACT_VERSION,
            connection_id: binding.connection_id.clone(),
            connection_epoch: binding.connection_epoch,
            request_id: binding.request_id,
            seat: binding.seat.clone(),
            attempt_id: context.attempt_id,
            seat_generation: context.seat_generation,
            lifecycle_id: context.lifecycle_id.clone(),
            mode: launch.launch_mode(),
            authority_id: launch.authority_id().as_u128(),
            catalog_generation: launch.catalog_generation().as_u64(),
            session_id: launch.session_id().as_u128(),
            public_session_id: context.public_session_id.clone(),
            desktop_entry_identity: launch.desktop_entry_identity().clone(),
            desktop_entry_digest: *launch.desktop_entry_digest(),
            desktop_entry_path: os_bytes(launch.desktop_entry().as_os_str()),
            executable_identity: launch.executable_identity().clone(),
            executable: os_bytes(launch.executable().as_os_str()),
            argv: launch.argv().iter().map(|arg| os_bytes(arg)).collect(),
            profile,
        };
        built.validate_contract()?;
        Ok(built)
    }

    pub(crate) fn validate_contract(&self) -> Result<(), LaunchBindingError> {
        if self.contract_version != LAUNCH_BINDING_CONTRACT_VERSION {
            return Err(LaunchBindingError::InvalidContract);
        }
        if self.connection_id.is_empty()
            || self.seat.is_empty()
            || self.attempt_id == 0
            || self.authority_id == 0
            || self.catalog_generation == 0
            || self.session_id == 0
            || self.public_session_id.is_empty()
            || self.desktop_entry_path.is_empty()
            || self.executable.is_empty()
            || self.argv.is_empty()
            || self.argv.len() > niralis_session::SessionExecPlan::MAX_ARGC
        {
            return Err(LaunchBindingError::InvalidContract);
        }
        match (self.mode, self.profile.as_ref()) {
            (LaunchMode::Traditional, None) => Ok(()),
            (LaunchMode::TrustedProfile, Some(profile)) => {
                let SessionPlanDigestAlgorithm::Sha256 = profile.digest_algorithm;
                if profile.profile_version != 1
                    || profile.profile_id.is_empty()
                    || profile.profile_path.is_empty()
                    || profile.executable != self.executable
                    || profile.executable_digest != self.executable_identity.digest
                    || profile.executable_identity != self.executable_identity
                    || profile.profile_digest == [0u8; 32]
                    || profile.executable_digest == [0u8; 32]
                {
                    return Err(LaunchBindingError::InvalidContract);
                }
                Ok(())
            }
            _ => Err(LaunchBindingError::InvalidContract),
        }
    }
}

fn os_bytes(value: &std::ffi::OsStr) -> Vec<u8> {
    std::os::unix::ffi::OsStrExt::as_bytes(value).to_vec()
}
