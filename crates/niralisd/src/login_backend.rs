mod cancellation;
mod local;
mod pam_worker;
mod plan;

use niralis_auth::MockAuthenticator;
use niralis_discovery::{LaunchMode, PreparedSessionLaunch, ResolvedSessionLaunchSpec};
use niralis_protocol::SessionInfo;
use niralis_session::{
    LoginRequestBinding, RecoveryAdminRequest, RecoveryAdminResponse, StartedSession,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{AuthBackend, Config, SessionLauncherBackend};
use crate::error::{NiralisdError, Result};
use crate::handler::ConsumedLaunchBinding;
use crate::session_launcher::{build_session_launcher, build_worker_session_launcher};

pub use local::{LocalLoginBackend, LocalLoginBackendFactory};
pub use pam_worker::PamWorkerLoginBackend;

pub struct LoginAttempt {
    pub cancel: Option<niralis_session::AttemptCancelState>,
    pub username: String,
    pub password: Zeroizing<String>,
    pub session: SessionInfo,
    pub launch_mode: LaunchMode,
    pub launch_spec: Option<ResolvedSessionLaunchSpec>,
    pub prepared_launch: Option<PreparedSessionLaunch>,
    pub(crate) consumed_binding: Option<ConsumedLaunchBinding>,
    pub attempt_id: u64,
    pub seat_generation: Option<u64>,
    pub connection: Option<LoginRequestBinding>,
    pub conversation: Option<Arc<dyn niralis_session::PamConversationTransport>>,
}

static NEXT_LOGIN_ATTEMPT_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_login_attempt_id() -> u64 {
    let id = NEXT_LOGIN_ATTEMPT_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        NEXT_LOGIN_ATTEMPT_ID.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LoginBackendError {
    #[error("login cancellation was accepted")]
    Cancelled,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("authenticated session failed")]
    AuthenticatedSessionFailed,
    #[error("login infrastructure failed")]
    InfrastructureFailed,
    #[error("session seat is unavailable")]
    SeatUnavailable,
    #[error("session worker died and was recovered")]
    WorkerDiedAndWasRecovered,
    #[error("session worker recovery is incomplete")]
    WorkerRecoveryIncomplete,
}

pub trait LoginBackend: Send + Sync {
    fn observe_seat(&self, _seat: &str) -> niralis_session::SeatObservation {
        niralis_session::SeatObservation::backend_unavailable()
    }
    fn startup_capture_state(
        &self,
    ) -> std::result::Result<niralis_discovery::ProfileCaptureStartupState, LoginBackendError> {
        Err(LoginBackendError::InfrastructureFailed)
    }
    /// Seal legacy profile admission before the child may own it. Failure must
    /// leave the child unable to write; traditional sessions remain unchanged.
    fn seal_legacy_profile_admission(&self) -> bool {
        false
    }
    fn reserve_authenticated_profile(
        &self,
        _request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest,
    ) -> niralis_session::profile_supervisor_candidate::ProfileReservationOutcome {
        niralis_session::profile_supervisor_candidate::ProfileReservationOutcome::Indeterminate
    }
    /// Persist capture intent in the single arbiter; closed by default.
    fn authorize_authenticated_profile_capture(
        &self,
        _request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest,
    ) -> Option<niralis_discovery::ProfileCaptureTicket> {
        None
    }
    /// True only when the arbiter verified the proof and freed the seat.
    fn rollback_authenticated_profile(
        &self,
        _request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest,
    ) -> bool {
        false
    }
    /// Receives the single arbiter-held reservation. Backends that cannot own it
    /// refuse; the reservation then stays retained by the arbiter.
    fn login_with_profile_handoff(
        &self,
        _attempt: LoginAttempt,
        _handoff: niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> std::result::Result<StartedSession, LoginBackendError> {
        Err(LoginBackendError::InfrastructureFailed)
    }
    fn login(
        &self,
        attempt: LoginAttempt,
    ) -> std::result::Result<StartedSession, LoginBackendError>;

    fn shutdown_sessions(&self) {}

    fn seat_generation(&self, _seat: &str) -> Option<u64> {
        Some(0)
    }

    fn cancel_login(&self, _binding: &LoginRequestBinding) -> bool {
        false
    }

    fn recovery_admin(
        &self,
        _request: RecoveryAdminRequest,
    ) -> std::result::Result<RecoveryAdminResponse, LoginBackendError> {
        Err(LoginBackendError::InfrastructureFailed)
    }
}

impl<T> LoginBackend for Box<T>
where
    T: LoginBackend + ?Sized,
{
    fn observe_seat(&self, seat: &str) -> niralis_session::SeatObservation {
        (**self).observe_seat(seat)
    }
    fn login(
        &self,
        attempt: LoginAttempt,
    ) -> std::result::Result<StartedSession, LoginBackendError> {
        (**self).login(attempt)
    }

    fn login_with_profile_handoff(
        &self,
        attempt: LoginAttempt,
        handoff: niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> std::result::Result<StartedSession, LoginBackendError> {
        (**self).login_with_profile_handoff(attempt, handoff)
    }

    fn startup_capture_state(
        &self,
    ) -> std::result::Result<niralis_discovery::ProfileCaptureStartupState, LoginBackendError> {
        (**self).startup_capture_state()
    }

    fn shutdown_sessions(&self) {
        (**self).shutdown_sessions();
    }
    fn seal_legacy_profile_admission(&self) -> bool {
        (**self).seal_legacy_profile_admission()
    }
    fn authorize_authenticated_profile_capture(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileCaptureIntentRequest,
    ) -> Option<niralis_discovery::ProfileCaptureTicket> {
        (**self).authorize_authenticated_profile_capture(request)
    }
    fn rollback_authenticated_profile(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest,
    ) -> bool {
        (**self).rollback_authenticated_profile(request)
    }

    fn seat_generation(&self, seat: &str) -> Option<u64> {
        (**self).seat_generation(seat)
    }
    fn reserve_authenticated_profile(
        &self,
        request: niralis_session::profile_supervisor_candidate::AuthenticatedProfileRequest,
    ) -> niralis_session::profile_supervisor_candidate::ProfileReservationOutcome {
        (**self).reserve_authenticated_profile(request)
    }

    fn cancel_login(&self, binding: &LoginRequestBinding) -> bool {
        (**self).cancel_login(binding)
    }

    fn recovery_admin(
        &self,
        request: RecoveryAdminRequest,
    ) -> std::result::Result<RecoveryAdminResponse, LoginBackendError> {
        (**self).recovery_admin(request)
    }
}

pub fn build_login_backend(config: &Config) -> Result<Box<dyn LoginBackend>> {
    match (config.auth.backend, config.session.launcher) {
        (AuthBackend::Mock, SessionLauncherBackend::Mock)
        | (AuthBackend::Mock, SessionLauncherBackend::Worker) => Ok(Box::new(
            LocalLoginBackend::new(MockAuthenticator, build_session_launcher(config)?),
        )),
        (AuthBackend::Pam, SessionLauncherBackend::Worker) => {
            Ok(Box::new(PamWorkerLoginBackend::new(
                build_worker_session_launcher(config)?,
                config.auth.pam_service.clone(),
            )))
        }
        (AuthBackend::Pam, SessionLauncherBackend::Mock) => {
            Err(NiralisdError::InvalidAuthLauncherCombination)
        }
    }
}

pub(crate) fn map_session_error(error: niralis_session::SessionError) -> LoginBackendError {
    match error {
        niralis_session::SessionError::LoginCancelled => LoginBackendError::Cancelled,
        niralis_session::SessionError::AuthenticationFailed => {
            LoginBackendError::AuthenticationFailed
        }
        niralis_session::SessionError::AuthenticatedSessionFailed
        | niralis_session::SessionError::StartFailed => {
            LoginBackendError::AuthenticatedSessionFailed
        }
        niralis_session::SessionError::SessionSeatUnavailable => LoginBackendError::SeatUnavailable,
        niralis_session::SessionError::WorkerDiedAndWasRecovered => {
            LoginBackendError::WorkerDiedAndWasRecovered
        }
        niralis_session::SessionError::WorkerRecoveryIncomplete => {
            LoginBackendError::WorkerRecoveryIncomplete
        }
        niralis_session::SessionError::PersistentRecoveryUnavailable => {
            LoginBackendError::InfrastructureFailed
        }
        _ => LoginBackendError::InfrastructureFailed,
    }
}
