use niralis_session::{
    LoginBackendFactory, RecoveryAdminRequest, RecoveryAdminResponse, StartedSession,
    UnauthenticatedLoginRequest, UnboundLoginBackend, WorkerSessionLauncher,
};

use super::{map_session_error, LoginAttempt, LoginBackend, LoginBackendError};

pub struct PamWorkerLoginBackend {
    launcher: WorkerSessionLauncher,
    attempts: super::cancellation::BackendAttempts,
    pam_service: String,
}

struct WorkerBackendFactory;
struct UnboundWorkerBackend;

impl LoginBackendFactory for WorkerBackendFactory {
    fn create_unbound(
        &self,
    ) -> Result<Box<dyn UnboundLoginBackend>, niralis_session::SessionError> {
        Ok(Box::new(UnboundWorkerBackend))
    }
}

impl UnboundLoginBackend for UnboundWorkerBackend {
    fn authenticate(
        self: Box<Self>,
        request: &UnauthenticatedLoginRequest,
        _secret: niralis_session::LoginSecret,
    ) -> Result<String, niralis_session::SessionError> {
        Ok(request.username.clone())
    }
}

impl PamWorkerLoginBackend {
    pub fn new(launcher: WorkerSessionLauncher, pam_service: String) -> Self {
        Self {
            launcher,
            attempts: super::cancellation::BackendAttempts::default(),
            pam_service,
        }
    }
}

impl LoginBackend for PamWorkerLoginBackend {
    fn seal_legacy_profile_admission(&self) -> bool {
        self.launcher.seal_legacy_profile_admission().is_ok()
    }

    fn login(&self, attempt: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
        let mut registration = self.attempts.register(&attempt)?;
        let launch_plan = attempt.exec_plan()?;
        let request = UnauthenticatedLoginRequest {
            username: attempt.username,
            session: attempt.session,
            attempt_id: attempt.attempt_id,
            expected_launch_mode: match attempt.launch_mode {
                niralis_discovery::LaunchMode::Traditional => {
                    niralis_session::SessionExecPlanMode::Traditional
                }
                niralis_discovery::LaunchMode::TrustedProfile => {
                    niralis_session::SessionExecPlanMode::TrustedProfile
                }
            },
            launch_plan: Some(launch_plan),
            pam_service: Some(self.pam_service.clone()),
            connection: attempt.connection,
        };
        let secret = niralis_session::LoginSecret::new(attempt.password.to_string());
        registration.handoff();
        match attempt.cancel {
            Some(cancel) => self.launcher.begin_login_with_conversation_and_cancel(
                request,
                secret,
                &WorkerBackendFactory,
                attempt.conversation,
                cancel,
            ),
            None => self.launcher.begin_login_with_conversation(
                request,
                secret,
                &WorkerBackendFactory,
                attempt.conversation,
            ),
        }
        .map_err(map_session_error)
    }

    fn login_with_profile_handoff(
        &self,
        attempt: LoginAttempt,
        handoff: niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> Result<StartedSession, LoginBackendError> {
        let Some(cancel) = attempt.cancel.clone() else {
            return Err(LoginBackendError::InfrastructureFailed);
        };
        let unclaimed = |handoff| {
            let outcome = self
                .launcher
                .rollback_unclaimed_profile_handoff(handoff, &cancel);
            Err(if outcome == niralis_session::RecoveryOutcome::Completed {
                LoginBackendError::InfrastructureFailed
            } else {
                LoginBackendError::WorkerRecoveryIncomplete
            })
        };
        let mut registration = match self.attempts.register(&attempt) {
            Ok(r) => r,
            Err(_) => return unclaimed(handoff),
        };
        let launch_plan = match attempt.exec_plan() {
            Ok(plan) => plan,
            Err(_) => return unclaimed(handoff),
        };
        let request = UnauthenticatedLoginRequest {
            username: attempt.username,
            session: attempt.session,
            attempt_id: attempt.attempt_id,
            expected_launch_mode: niralis_session::SessionExecPlanMode::TrustedProfile,
            launch_plan: Some(launch_plan),
            pam_service: Some(self.pam_service.clone()),
            connection: attempt.connection,
        };
        let secret = niralis_session::LoginSecret::new(attempt.password.to_string());
        registration.handoff();
        self.launcher
            .begin_authenticated_profile_login(
                request,
                secret,
                attempt.conversation,
                cancel,
                handoff,
            )
            .map_err(map_session_error)
    }

    fn cancel_login(&self, binding: &niralis_session::LoginRequestBinding) -> bool {
        self.attempts.cancel(binding)
    }

    fn shutdown_sessions(&self) {
        self.launcher.shutdown_sessions();
    }

    fn reserve_authenticated_profile(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest,
    ) -> niralis_session::profile_supervisor_candidate::ProfileReservationOutcome {
        self.launcher.reserve_authenticated_profile(request)
    }
    fn authorize_authenticated_profile_capture(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest,
    ) -> Option<niralis_discovery::ProfileCaptureTicket> {
        self.launcher
            .authorize_authenticated_profile_capture(request)
            .ok()
    }
    fn rollback_authenticated_profile(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest,
    ) -> bool {
        self.launcher
            .rollback_authenticated_profile(request)
            .is_ok()
    }
    fn startup_capture_state(
        &self,
    ) -> std::result::Result<niralis_discovery::ProfileCaptureStartupState, LoginBackendError> {
        self.launcher
            .startup_capture_state()
            .map_err(map_session_error)
    }

    fn observe_seat(&self, seat: &str) -> niralis_session::SeatObservation {
        self.launcher.observe_seat(seat)
    }
    fn seat_generation(&self, seat: &str) -> Option<u64> {
        self.launcher.seat_generation(seat)
    }

    fn recovery_admin(
        &self,
        request: RecoveryAdminRequest,
    ) -> Result<RecoveryAdminResponse, LoginBackendError> {
        self.launcher
            .recovery_admin(request)
            .map_err(map_session_error)
    }
}
