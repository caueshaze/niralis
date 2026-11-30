impl SessionExecPlan {
    pub fn bind_transaction(
        &mut self,
        transaction: WorkerTransactionIdentity,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.bind_transaction_inner(&transaction, None, false)
    }

    pub fn bind_worker_transaction(
        &mut self,
        transaction: &WorkerTransactionIdentity,
        connection: Option<&crate::LoginRequestBinding>,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.bind_transaction_inner(transaction, connection, true)
    }

    fn bind_transaction_inner(
        &mut self,
        transaction: &WorkerTransactionIdentity,
        connection: Option<&crate::LoginRequestBinding>,
        require_connection: bool,
    ) -> Result<(), SessionExecPlanValidationError> {
        if !valid_worker_transaction_identity(transaction) {
            return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
        }
        self.validate_contract()?;
        if let Some(profile) = self.trusted_profile.as_deref_mut() {
            if profile.transaction.is_some()
                || transaction.seat != profile.request_binding.seat
                || Some(transaction.seat_generation)
                    != profile.pre_admission_seat_generation.checked_add(1)
                || (require_connection && connection != Some(&profile.request_binding))
            {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            }
            profile.transaction = Some(transaction.clone());
        }
        Ok(())
    }

    pub fn validate_contract(&self) -> Result<(), SessionExecPlanValidationError> {
        if self.contract_version != SESSION_EXEC_PLAN_CONTRACT_VERSION {
            return Err(SessionExecPlanValidationError::UnsupportedVersion);
        }
        if !valid_path_bytes(&self.source_path, false)
            || !valid_path_bytes(&self.executable, true)
            || !valid_argv(&self.argv)
        {
            return Err(SessionExecPlanValidationError::InvalidShape);
        }
        match self.mode {
            SessionExecPlanMode::Traditional => {
                if self.trusted_profile.is_some() {
                    return Err(SessionExecPlanValidationError::ModeMismatch);
                }
                Ok(())
            }
            SessionExecPlanMode::TrustedProfile => {
                let Some(profile) = self.trusted_profile.as_deref() else {
                    return Err(SessionExecPlanValidationError::MissingTrustedProfile);
                };
                validate_trusted_profile_contract(self, profile)
            }
        }
    }

    pub fn validate_for_transaction(
        &self,
        expected: &WorkerTransactionIdentity,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.validate_for_transaction_inner(expected, None, false)
    }

    pub fn validate_for_worker_transaction(
        &self,
        expected: &WorkerTransactionIdentity,
        connection: Option<&crate::LoginRequestBinding>,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.validate_for_transaction_inner(expected, connection, true)
    }

    fn validate_for_transaction_inner(
        &self,
        expected: &WorkerTransactionIdentity,
        connection: Option<&crate::LoginRequestBinding>,
        require_connection: bool,
    ) -> Result<(), SessionExecPlanValidationError> {
        self.validate_contract()?;
        if !valid_worker_transaction_identity(expected) {
            return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
        }
        if let Some(profile) = self.trusted_profile.as_deref() {
            if require_connection && connection != Some(&profile.request_binding) {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            }
            if expected.seat != profile.request_binding.seat
                || Some(expected.seat_generation)
                    != profile.pre_admission_seat_generation.checked_add(1)
            {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            }
            let Some(bound) = profile.transaction.as_ref() else {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            };
            if bound.transaction_id != expected.transaction_id
                || bound.admission_attempt_id != expected.admission_attempt_id
                || bound.lifecycle_id != expected.lifecycle_id
                || bound.seat != expected.seat
                || bound.seat_generation != expected.seat_generation
                || bound.stage != WORKER_TRANSACTION_STAGE_RESERVED
                || expected.stage != WORKER_TRANSACTION_STAGE_RESERVED
            {
                return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), SessionExecPlanValidationError> {
        self.validate_contract()?;
        if self.is_trusted_profile() {
            return Err(SessionExecPlanValidationError::TrustedProfileExecutionDisabled);
        }
        Ok(())
    }
}

fn validate_trusted_profile_contract(
    plan: &SessionExecPlan,
    profile: &TrustedProfileExecContract,
) -> Result<(), SessionExecPlanValidationError> {
    if profile.contract_version != TRUSTED_PROFILE_EXEC_CONTRACT_VERSION
        || profile.profile_version != 1
    {
        return Err(SessionExecPlanValidationError::UnsupportedVersion);
    }
    if !valid_path_bytes(&plan.source_path, true) || !valid_path_bytes(&profile.profile_path, true) {
        return Err(SessionExecPlanValidationError::InvalidShape);
    }
    if profile.executable != plan.executable || profile.argv != plan.argv {
        return Err(SessionExecPlanValidationError::ModeMismatch);
    }
    if plan.argv[0] != plan.executable {
        return Err(SessionExecPlanValidationError::InvalidShape);
    }
    let SessionPlanDigestAlgorithm::Sha256 = profile.digest_algorithm;
    if profile.authority_id == 0
        || profile.catalog_generation == 0
        || profile.session_id == 0
        || !valid_profile_id(&profile.profile_id)
        || !valid_file_identity(&profile.desktop_entry_identity, MAX_PROFILE_DOCUMENT_BYTES)
        || !valid_file_identity(&profile.profile_identity, MAX_PROFILE_DOCUMENT_BYTES)
        || !valid_file_identity(&profile.executable_identity, MAX_PROFILE_EXECUTABLE_BYTES)
        || profile.desktop_entry_digest == [0u8; 32]
        || profile.profile_digest == [0u8; 32]
        || profile.executable_digest == [0u8; 32]
    {
        return Err(SessionExecPlanValidationError::InvalidIdentity);
    }
    if !valid_request_binding(&profile.request_binding) || profile.request_attempt_id == 0 {
        return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
    }
    if let Some(tx) = profile.transaction.as_ref() {
        if !valid_worker_transaction_identity(tx)
            || tx.seat != profile.request_binding.seat
            || Some(tx.seat_generation) != profile.pre_admission_seat_generation.checked_add(1)
        {
            return Err(SessionExecPlanValidationError::InvalidTransactionBinding);
        }
    }
    Ok(())
}

fn valid_path_bytes(bytes: &[u8], require_absolute: bool) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_PLAN_PATH_BYTES || bytes.contains(&0) {
        return false;
    }
    !require_absolute || std::path::Path::new(std::ffi::OsStr::from_bytes(bytes)).is_absolute()
}

fn valid_argv(argv: &[Vec<u8>]) -> bool {
    !argv.is_empty()
        && argv.len() <= SessionExecPlan::MAX_ARGC
        && argv
            .iter()
            .all(|arg| !arg.is_empty() && arg.len() <= SessionExecPlan::MAX_ARG_BYTES && !arg.contains(&0))
        && argv
            .iter()
            .try_fold(0usize, |sum, arg| sum.checked_add(arg.len() + 1))
            .is_some_and(|total| total <= SessionExecPlan::MAX_ARGV_BYTES)
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PROFILE_ID_BYTES
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn valid_file_identity(id: &SerializedFileIdentity, max_size: u64) -> bool {
    id.inode > 0 && id.size > 0 && id.size <= max_size
}

fn valid_request_binding(binding: &crate::LoginRequestBinding) -> bool {
    !binding.connection_id.is_empty()
        && binding.connection_id.len() <= 256
        && !binding.connection_id.as_bytes().contains(&0)
        && binding.connection_epoch > 0
        && binding.request_id > 0
        && !binding.seat.is_empty()
        && binding.seat.len() <= MAX_PROFILE_ID_BYTES
        && !binding.seat.as_bytes().contains(&0)
}

fn valid_worker_transaction_identity(tx: &WorkerTransactionIdentity) -> bool {
    !tx.transaction_id.is_empty()
        && tx.transaction_id.len() <= MAX_PROFILE_ID_BYTES
        && !tx.transaction_id.as_bytes().contains(&0)
        && tx.admission_attempt_id > 0
        && !tx.lifecycle_id.is_empty()
        && tx.lifecycle_id == tx.transaction_id
        && !tx.seat.is_empty()
        && tx.seat.len() <= MAX_PROFILE_ID_BYTES
        && !tx.seat.as_bytes().contains(&0)
        && tx.seat_generation > 0
        && tx.stage == WORKER_TRANSACTION_STAGE_RESERVED
}
