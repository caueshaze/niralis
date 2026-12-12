use tracing::info;

use crate::{
    next_cancel_operation_id, AttemptCancelIdentity, AttemptCancelPhase, AttemptCancelState,
    LoginBackendFactory, RecoveryOutcome, SessionError, SessionLauncher, StartedSession,
    UnauthenticatedLoginRequest,
};

#[derive(Debug, Default)]
pub struct MockSessionLauncher;

impl MockSessionLauncher {
    fn begin_login_inner(
        &self,
        request: UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        factory: &dyn LoginBackendFactory,
        cancel: &AttemptCancelState,
    ) -> Result<StartedSession, SessionError> {
        if cancel.ensure_pre_admission().is_err() {
            return Err(SessionError::LoginCancelled);
        }
        if let Err(err) = request.validate() {
            let _ = cancel.fail_without_cancel(RecoveryOutcome::Failed);
            return Err(err);
        }
        let op = next_cancel_operation_id();
        if cancel.begin_operation(op).is_err() {
            let _ = cancel.ensure_pre_admission();
            return Err(SessionError::LoginCancelled);
        }
        let auth_result = factory
            .create_unbound()
            .and_then(|backend| backend.authenticate(&request, secret));
        if cancel.complete_operation(op, false).is_err() {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        if cancel.phase() == AttemptCancelPhase::RecoveryCompleted {
            return Err(SessionError::LoginCancelled);
        }
        let username = match auth_result {
            Ok(username) => username,
            Err(err) => {
                let _ = cancel.fail_without_cancel(RecoveryOutcome::Failed);
                return Err(err);
            }
        };
        if cancel.begin_commit().is_err() {
            return Err(SessionError::LoginCancelled);
        }
        if cancel.complete_commit().is_err() {
            let _ = cancel.fail_commit(RecoveryOutcome::Failed);
            return Err(SessionError::WorkerProtocolFailed);
        }
        info!(
            username = %username,
            session = %request.session.id,
            "mock login admitted and started"
        );

        Ok(StartedSession {
            username,
            session: request.session,
        })
    }
}

impl SessionLauncher for MockSessionLauncher {
    fn startup_capture_state(
        &self,
    ) -> Result<niralis_discovery::ProfileCaptureStartupState, SessionError> {
        Ok(niralis_discovery::ProfileCaptureStartupState::Ready)
    }
    fn begin_login(
        &self,
        request: UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        factory: &dyn LoginBackendFactory,
    ) -> Result<StartedSession, SessionError> {
        let request_id = request
            .connection
            .as_ref()
            .map(|b| b.request_id)
            .unwrap_or(1)
            .max(1);
        let attempt_id = request.attempt_id.max(1);
        let identity = AttemptCancelIdentity::new(request_id, attempt_id)
            .map_err(|_| SessionError::WorkerProtocolFailed)?;
        let (cancel, _handle) = AttemptCancelState::new(identity);
        self.begin_login_inner(request, secret, factory, &cancel)
    }

    fn begin_login_with_cancel(
        &self,
        request: UnauthenticatedLoginRequest,
        secret: crate::LoginSecret,
        factory: &dyn LoginBackendFactory,
        cancel: AttemptCancelState,
    ) -> Result<StartedSession, SessionError> {
        let expected_request_id = request.connection.as_ref().map(|b| b.request_id);
        if expected_request_id != Some(cancel.identity().request_id)
            || request.attempt_id != cancel.identity().attempt_id
        {
            let _ = cancel.fail_without_cancel(RecoveryOutcome::Failed);
            return Err(SessionError::WorkerProtocolFailed);
        }
        self.begin_login_inner(request, secret, factory, &cancel)
    }
}
