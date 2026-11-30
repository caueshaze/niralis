pub const SESSION_EXEC_PLAN_CONTRACT_VERSION: u32 = 1;
pub const TRUSTED_PROFILE_EXEC_CONTRACT_VERSION: u32 = 1;
pub const WORKER_TRANSACTION_STAGE_RESERVED: &str = "reserved";

const MAX_PLAN_PATH_BYTES: usize = 4096;
const MAX_PROFILE_DOCUMENT_BYTES: u64 = 65_536;
const MAX_PROFILE_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PROFILE_ID_BYTES: usize = 128;

fn default_exec_plan_contract_version() -> u32 {
    SESSION_EXEC_PLAN_CONTRACT_VERSION
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionExecPlanMode {
    #[default]
    Traditional,
    TrustedProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPlanDigestAlgorithm {
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerializedFileIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_ns: Option<u128>,
}

/// Serialized trusted-profile execution contract.
///
/// `digest_algorithm` (`SessionPlanDigestAlgorithm::Sha256`) applies to
/// `profile_digest` and `executable_digest`; `desktop_entry_digest` retains
/// the legacy catalog `DefaultHasher` fingerprint and must not be labeled as
/// SHA-256. These fields represent verified selection metadata and transaction
/// bindings across process boundaries; serialized bytes do NOT grant an OS
/// capability or prove target immutability at exec time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProfileExecContract {
    pub contract_version: u32,
    pub authority_id: u128,
    pub catalog_generation: u64,
    pub session_id: u128,
    pub desktop_entry_identity: SerializedFileIdentity,
    pub desktop_entry_digest: [u8; 32],
    pub profile_id: String,
    pub profile_version: u32,
    pub digest_algorithm: SessionPlanDigestAlgorithm,
    pub profile_path: Vec<u8>,
    pub profile_identity: SerializedFileIdentity,
    pub profile_digest: [u8; 32],
    pub executable: Vec<u8>,
    pub executable_identity: SerializedFileIdentity,
    pub executable_digest: [u8; 32],
    pub argv: Vec<Vec<u8>>,
    pub request_binding: crate::LoginRequestBinding,
    pub request_attempt_id: u64,
    pub pre_admission_seat_generation: u64,
    pub transaction: Option<WorkerTransactionIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionExecPlan {
    #[serde(default = "default_exec_plan_contract_version")]
    pub contract_version: u32,
    #[serde(default)]
    pub mode: SessionExecPlanMode,
    pub source_path: Vec<u8>,
    pub executable: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_profile: Option<Box<TrustedProfileExecContract>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionExecPlanValidationError {
    InvalidShape,
    UnsupportedVersion,
    ModeMismatch,
    MissingTrustedProfile,
    InvalidIdentity,
    InvalidTransactionBinding,
    TrustedProfileExecutionDisabled,
}

impl SessionExecPlan {
    pub const MAX_ARGC: usize = 64;
    pub const MAX_ARG_BYTES: usize = 4096;
    pub const MAX_ARGV_BYTES: usize = 16 * 1024;

    pub fn traditional(source_path: Vec<u8>, executable: Vec<u8>, argv: Vec<Vec<u8>>) -> Self {
        Self {
            contract_version: SESSION_EXEC_PLAN_CONTRACT_VERSION,
            mode: SessionExecPlanMode::Traditional,
            source_path,
            executable,
            argv,
            trusted_profile: None,
        }
    }

    pub fn trusted_profile(source_path: Vec<u8>, contract: TrustedProfileExecContract) -> Self {
        Self {
            contract_version: SESSION_EXEC_PLAN_CONTRACT_VERSION,
            mode: SessionExecPlanMode::TrustedProfile,
            source_path,
            executable: contract.executable.clone(),
            argv: contract.argv.clone(),
            trusted_profile: Some(Box::new(contract)),
        }
    }

    pub fn is_trusted_profile(&self) -> bool {
        self.mode == SessionExecPlanMode::TrustedProfile || self.trusted_profile.is_some()
    }

    pub fn from_bounded_json_slice(bytes: &[u8]) -> Result<Self, SessionExecPlanValidationError> {
        if bytes.is_empty() || bytes.len() > crate::MAX_WORKER_MESSAGE_BYTES {
            return Err(SessionExecPlanValidationError::InvalidShape);
        }
        let plan: Self = serde_json::from_slice(bytes)
            .map_err(|_| SessionExecPlanValidationError::InvalidShape)?;
        plan.validate_contract()?;
        Ok(plan)
    }

    pub fn validate_for_expected_mode(
        &self,
        expected_mode: SessionExecPlanMode,
    ) -> Result<(), SessionExecPlanValidationError> {
        if self.mode != expected_mode {
            return Err(SessionExecPlanValidationError::ModeMismatch);
        }
        self.validate_contract()
    }

    pub fn validate_request_binding(
        &self,
        attempt_id: u64,
        connection: Option<&crate::LoginRequestBinding>,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.validate_contract()?;
        if attempt_id == 0 {
            return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
        }
        if let Some(profile) = self.trusted_profile.as_deref() {
            if connection != Some(&profile.request_binding)
                || attempt_id != profile.request_attempt_id
            {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            }
        }
        Ok(())
    }
}
