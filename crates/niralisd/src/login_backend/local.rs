use niralis_auth::Authenticator;
use niralis_session::{
    LoginBackendFactory, SessionLauncher, StartedSession, UnauthenticatedLoginRequest,
    UnboundLoginBackend,
};
use std::sync::Arc;

use super::{map_session_error, LoginAttempt, LoginBackend, LoginBackendError};

pub struct LocalLoginBackendFactory {
    authenticator: Arc<dyn Authenticator>,
}

impl LocalLoginBackendFactory {
    pub fn new<A: Authenticator + 'static>(authenticator: A) -> Self {
        Self {
            authenticator: Arc::new(authenticator),
        }
    }
}

impl LoginBackendFactory for LocalLoginBackendFactory {
    fn create_unbound(
        &self,
    ) -> Result<Box<dyn UnboundLoginBackend>, niralis_session::SessionError> {
        Ok(Box::new(UnboundLocalBackend {
            authenticator: Arc::clone(&self.authenticator),
        }))
    }
}

struct UnboundLocalBackend {
    authenticator: Arc<dyn Authenticator>,
}

impl UnboundLoginBackend for UnboundLocalBackend {
    fn authenticate(
        self: Box<Self>,
        request: &UnauthenticatedLoginRequest,
        secret: niralis_session::LoginSecret,
    ) -> Result<String, niralis_session::SessionError> {
        let secret = secret.consume();
        let transaction = self
            .authenticator
            .authenticate(&request.username, &secret)
            .map_err(|_| niralis_session::SessionError::AuthenticationFailed)?;
        Ok(transaction.user().username.clone())
    }
}

pub struct LocalLoginBackend<A, S> {
    factory: LocalLoginBackendFactory,
    attempts: super::cancellation::BackendAttempts,
    session_launcher: S,
    _marker: std::marker::PhantomData<fn() -> A>,
}

impl<A: Authenticator + 'static, S> LocalLoginBackend<A, S> {
    pub fn new(authenticator: A, session_launcher: S) -> Self {
        Self {
            factory: LocalLoginBackendFactory::new(authenticator),
            attempts: super::cancellation::BackendAttempts::default(),
            session_launcher,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<A, S> LoginBackend for LocalLoginBackend<A, S>
where
    A: Authenticator,
    S: SessionLauncher,
{
    fn startup_capture_state(
        &self,
    ) -> std::result::Result<niralis_discovery::ProfileCaptureStartupState, LoginBackendError> {
        self.session_launcher
            .startup_capture_state()
            .map_err(map_session_error)
    }

    fn observe_seat(&self, seat: &str) -> niralis_session::SeatObservation {
        self.session_launcher.observe_seat(seat)
    }
    fn login(&self, attempt: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
        // Generic session launchers do not implement profile capability transfer.
        if attempt.launch_mode != niralis_discovery::LaunchMode::Traditional {
            return Err(LoginBackendError::InfrastructureFailed);
        }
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
            pam_service: None,
            connection: attempt.connection,
        };
        let secret = niralis_session::LoginSecret::new(attempt.password.to_string());
        registration.handoff();
        match attempt.cancel {
            Some(cancel) => self.session_launcher.begin_login_with_cancel(
                request,
                secret,
                &self.factory,
                cancel,
            ),
            None => self
                .session_launcher
                .begin_login(request, secret, &self.factory),
        }
        .map_err(map_session_error)
    }
    fn cancel_login(&self, binding: &niralis_session::LoginRequestBinding) -> bool {
        self.attempts.cancel(binding)
    }
}

#[cfg(test)]
#[test]
fn d2_local_backend_forwards_launcher_capture_retention() {
    struct Retained;
    impl SessionLauncher for Retained {
        fn startup_capture_state(
            &self,
        ) -> Result<niralis_discovery::ProfileCaptureStartupState, niralis_session::SessionError>
        {
            Ok(niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked)
        }
        fn begin_login(
            &self,
            _: UnauthenticatedLoginRequest,
            _: niralis_session::LoginSecret,
            _: &dyn LoginBackendFactory,
        ) -> Result<niralis_session::LoginStartOutcome, niralis_session::LoginStartError> {
            panic!("query must not login")
        }
    }
    let backend = LocalLoginBackend::new(niralis_auth::MockAuthenticator, Retained);
    assert_eq!(
        backend.startup_capture_state().unwrap(),
        niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked
    );
}
