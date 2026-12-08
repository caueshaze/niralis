use std::os::unix::ffi::OsStrExt;

use niralis_discovery::{FileIdentity, LaunchMode, PreparedSessionLaunch};
use niralis_session::{
    SerializedFileIdentity, SessionExecPlan, SessionExecPlanMode, SessionPlanDigestAlgorithm,
    TrustedProfileExecContract, TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
};

use super::{LoginAttempt, LoginBackendError};
use crate::handler::LaunchBindingContext;

impl LoginAttempt {
    pub(crate) fn contract_exec_plan(
        &self,
    ) -> std::result::Result<SessionExecPlan, LoginBackendError> {
        let profile_mode = self.launch_mode == LaunchMode::TrustedProfile
            || self
                .consumed_binding
                .as_ref()
                .is_some_and(|bound| bound.mode() == LaunchMode::TrustedProfile)
            || self.prepared_launch.as_ref().is_some_and(|plan| {
                plan.launch_mode() == LaunchMode::TrustedProfile || plan.profile().is_some()
            });
        if profile_mode {
            return self.build_trusted_profile_exec_plan();
        }
        let plan = if let Some(prepared) = self.prepared_launch.as_ref() {
            self.verify_consumed_binding(prepared)?;
            SessionExecPlan::traditional(
                prepared.desktop_entry().as_os_str().as_bytes().to_vec(),
                prepared.executable().as_os_str().as_bytes().to_vec(),
                prepared
                    .argv()
                    .iter()
                    .map(|arg| arg.as_bytes().to_vec())
                    .collect(),
            )
        } else {
            if self.consumed_binding.is_some() {
                return Err(LoginBackendError::InfrastructureFailed);
            }
            let spec = self
                .launch_spec
                .as_ref()
                .ok_or(LoginBackendError::InfrastructureFailed)?;
            SessionExecPlan::traditional(
                spec.source_path.as_os_str().as_bytes().to_vec(),
                spec.executable.as_os_str().as_bytes().to_vec(),
                spec.argv
                    .iter()
                    .map(|arg| arg.as_bytes().to_vec())
                    .collect(),
            )
        };
        plan.validate_for_expected_mode(SessionExecPlanMode::Traditional)
            .map_err(|_| LoginBackendError::InfrastructureFailed)?;
        Ok(plan)
    }

    pub(crate) fn exec_plan(&self) -> std::result::Result<SessionExecPlan, LoginBackendError> {
        let profile_mode = self.launch_mode == LaunchMode::TrustedProfile
            || self
                .consumed_binding
                .as_ref()
                .is_some_and(|bound| bound.mode() == LaunchMode::TrustedProfile)
            || self.prepared_launch.as_ref().is_some_and(|prepared| {
                prepared.launch_mode() == LaunchMode::TrustedProfile || prepared.profile().is_some()
            });
        if profile_mode {
            let state = self
                .cancel
                .as_ref()
                .ok_or(LoginBackendError::InfrastructureFailed)?;
            let connection = self
                .connection
                .as_ref()
                .ok_or(LoginBackendError::InfrastructureFailed)?;
            let prepared = self
                .prepared_launch
                .as_ref()
                .ok_or(LoginBackendError::InfrastructureFailed)?;
            let has_executable = state.has_prepared_executable(prepared)
                && state.pending_executable_verity_digest().is_some();
            let has_owner_selection = state.has_prepared_owner_selection(prepared);
            if (!has_executable && !has_owner_selection)
                || state.identity().attempt_id != self.attempt_id
                || state.identity().request_id != connection.request_id
                || state.ensure_pre_admission().is_err()
            {
                return Err(LoginBackendError::InfrastructureFailed);
            }
        }
        let plan = self.contract_exec_plan()?;
        if plan.is_trusted_profile() {
            // This only releases a transaction-bound plan to the worker
            // backend. Transfer and CommitExec still require independent
            // supervisor authorization; this is not that authorization.
            plan.validate_contract()
                .map_err(|_| LoginBackendError::InfrastructureFailed)?;
        } else {
            plan.validate()
                .map_err(|_| LoginBackendError::InfrastructureFailed)?;
        }
        Ok(plan)
    }

    fn build_trusted_profile_exec_plan(
        &self,
    ) -> std::result::Result<SessionExecPlan, LoginBackendError> {
        if self.launch_mode != LaunchMode::TrustedProfile {
            return Err(LoginBackendError::InfrastructureFailed);
        }
        let prepared = self
            .prepared_launch
            .as_ref()
            .ok_or(LoginBackendError::InfrastructureFailed)?;
        if prepared.launch_mode() != LaunchMode::TrustedProfile {
            return Err(LoginBackendError::InfrastructureFailed);
        }
        let connection = self
            .connection
            .as_ref()
            .ok_or(LoginBackendError::InfrastructureFailed)?;
        let seat_generation = self
            .seat_generation
            .ok_or(LoginBackendError::InfrastructureFailed)?;
        let profile = prepared
            .profile()
            .ok_or(LoginBackendError::InfrastructureFailed)?;
        let consumed = self
            .consumed_binding
            .as_ref()
            .ok_or(LoginBackendError::InfrastructureFailed)?;
        let context = LaunchBindingContext {
            attempt_id: self.attempt_id,
            seat_generation: Some(seat_generation),
            public_session_id: self.session.id.clone(),
        };
        consumed
            .consume_for_exec_plan(prepared, self.attempt_id, Some(connection), &context)
            .map_err(|_| LoginBackendError::InfrastructureFailed)?;
        let contract = TrustedProfileExecContract {
            contract_version: TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
            authority_id: prepared.authority_id().as_u128(),
            catalog_generation: prepared.catalog_generation().as_u64(),
            session_id: prepared.session_id().as_u128(),
            desktop_entry_identity: serialize_file_identity(prepared.desktop_entry_identity()),
            desktop_entry_digest: *prepared.desktop_entry_digest(),
            profile_id: profile.id().to_owned(),
            profile_version: profile.version(),
            digest_algorithm: SessionPlanDigestAlgorithm::Sha256,
            profile_path: profile.path().as_os_str().as_bytes().to_vec(),
            profile_identity: serialize_file_identity(profile.identity()),
            profile_digest: *profile.digest(),
            executable: profile.executable().as_os_str().as_bytes().to_vec(),
            executable_identity: serialize_file_identity(profile.executable_identity()),
            executable_digest: *profile.executable_digest(),
            argv: profile
                .argv()
                .iter()
                .map(|arg| arg.as_bytes().to_vec())
                .collect(),
            request_binding: connection.clone(),
            request_attempt_id: self.attempt_id,
            pre_admission_seat_generation: seat_generation,
            transaction: None,
        };
        let plan = SessionExecPlan::trusted_profile(
            prepared.desktop_entry().as_os_str().as_bytes().to_vec(),
            contract,
        );
        plan.validate_for_expected_mode(SessionExecPlanMode::TrustedProfile)
            .map_err(|_| LoginBackendError::InfrastructureFailed)?;
        Ok(plan)
    }

    fn verify_consumed_binding(
        &self,
        prepared: &PreparedSessionLaunch,
    ) -> std::result::Result<(), LoginBackendError> {
        let Some(consumed) = self.consumed_binding.as_ref() else {
            if self.connection.is_some() {
                return Err(LoginBackendError::InfrastructureFailed);
            }
            return Ok(());
        };
        let context = LaunchBindingContext {
            attempt_id: self.attempt_id,
            seat_generation: self.seat_generation,
            public_session_id: self.session.id.clone(),
        };
        consumed
            .consume_for_exec_plan(
                prepared,
                self.attempt_id,
                self.connection.as_ref(),
                &context,
            )
            .map_err(|_| LoginBackendError::InfrastructureFailed)
    }
}

fn serialize_file_identity(identity: &FileIdentity) -> SerializedFileIdentity {
    SerializedFileIdentity {
        device: identity.device,
        inode: identity.inode,
        size: identity.size,
        modified_ns: identity.modified_ns,
    }
}
