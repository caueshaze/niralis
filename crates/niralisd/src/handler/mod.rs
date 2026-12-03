mod contracts;
mod launch_binding;
mod login;
mod login_cancellation;
mod rate_limit;
mod transaction_delivery;
mod transactions;
pub use contracts::{RecoveryAdminHandler, RequestHandler};
pub(crate) use launch_binding::{ConsumedLaunchBinding, LaunchBindingContext};
include!("conversation.rs");

#[cfg(test)]
mod tests;
use std::sync::Arc;
use std::time::Duration;

use niralis_discovery::{DiscoveryError, SessionDirectory, UserDirectory};
use niralis_protocol::{DaemonStatus, NiralisRequest, NiralisResponse};

use crate::config::Config;
use crate::login_backend::LoginBackend;
use rate_limit::LoginRateLimiter;

pub struct DaemonHandler<L, U, D> {
    config: Config,
    login_backend: L,
    user_directory: U,
    session_directory: D,
    rate_limiter: std::sync::Mutex<LoginRateLimiter>,
    transactions: transactions::TransactionTable,
    profile_supervisor: crate::profile_supervisor::ProfileSupervisorCoordinator,
    #[cfg(test)]
    pre_consume_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    post_consume_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl<L, U, D> DaemonHandler<L, U, D>
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    pub fn new_with_profile_supervisor(config: Config, login_backend: L, user_directory: U, session_directory: D, profile_supervisor: crate::profile_supervisor::ProfileSupervisorCoordinator) -> Self {
        let mut handler = Self::new(config, login_backend, user_directory, session_directory);
        handler.profile_supervisor = profile_supervisor;
        handler
    }

    pub fn new(config: Config, login_backend: L, user_directory: U, session_directory: D) -> Self {
        let rate_limiter = LoginRateLimiter::new(
            config.auth.max_attempts,
            Duration::from_secs(config.auth.cooldown_seconds),
        );

        Self {
            config,
            login_backend,
            user_directory,
            session_directory,
            rate_limiter: std::sync::Mutex::new(rate_limiter),
            transactions: transactions::TransactionTable::new(),
            profile_supervisor: crate::profile_supervisor::ProfileSupervisorCoordinator::disabled(),
            #[cfg(test)]
            pre_consume_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            post_consume_hook: std::sync::Mutex::new(None),
        }
    }
}

impl<L, U, D> RequestHandler for DaemonHandler<L, U, D>
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    fn seat_generation(&self, seat: &niralis_protocol::SeatId) -> Option<u64> {
        self.login_backend.seat_generation(seat.as_str())
    }
    fn handle(&self, request: NiralisRequest) -> NiralisResponse {
        match request {
            NiralisRequest::Status => match self
                .session_directory
                .configured_session_id(&self.config.session.default)
            {
                Ok(default_session) => NiralisResponse::Status {
                    status: DaemonStatus {
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        socket: self.config.daemon.socket.display().to_string(),
                        default_session,
                        configured_default_session: self.config.session.default.clone(),
                        greeter_user: self.config.greeter.user.clone(),
                    },
                },
                Err(error) => discovery_error_response("default session", error),
            },
            NiralisRequest::GetUsers => match self.user_directory.list_users() {
                Ok(users) => NiralisResponse::Users { users },
                Err(error) => discovery_error_response("users", error),
            },
            NiralisRequest::GetSessions => match self.session_directory.list_sessions() {
                Ok(sessions) => NiralisResponse::Sessions { sessions },
                Err(error) => discovery_error_response("sessions", error),
            },
            NiralisRequest::Login {
                username,
                password,
                session,
            } => {
                #[cfg(test)]
                {
                    self.handle_test_authenticated(NiralisRequest::Login {
                        username,
                        password,
                        session,
                    })
                }
                #[cfg(not(test))]
                {
                    let _ = (username, password, session);
                    NiralisResponse::Error {
                        message: "login requires an authenticated greeter connection".to_owned(),
                    }
                }
            }
            NiralisRequest::Shutdown | NiralisRequest::Reboot => NiralisResponse::Error {
                message: "not implemented in phase 1".to_owned(),
            },
        }
    }

    fn handle_authenticated(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
    ) -> NiralisResponse {
        self.handle_login_with_conversation(authority, request_id, request, None, None)
    }

    fn handle_authenticated_with_transport(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
        conversation: Arc<dyn niralis_session::PamConversationTransport>,
    ) -> NiralisResponse {
        self.handle_login_with_conversation(
            authority,
            request_id,
            request,
            Some(conversation),
            None,
        )
    }

    fn prepare_login(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
    ) -> Result<Option<niralis_session::AttemptCancelState>, NiralisResponse> {
        let binding = niralis_session::LoginRequestBinding {
            connection_id: authority.connection_id().as_str().to_owned(),
            connection_epoch: authority.connection_epoch(),
            request_id,
            seat: authority.seat().as_str().to_owned(),
        };
        transactions::begin(&self.transactions, &binding)
            .map(Some)
            .map_err(|_| NiralisResponse::Error {
                message: "duplicate login request".to_owned(),
            })
    }

    fn handle_prepared_login(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
        conversation: Arc<dyn niralis_session::PamConversationTransport>,
        cancel: Option<niralis_session::AttemptCancelState>,
    ) -> NiralisResponse {
        self.handle_login_with_conversation(
            authority,
            request_id,
            request,
            Some(conversation),
            cancel,
        )
    }

    fn connection_closed(&self, authority: &crate::connection::GreeterConnectionAuthority) {
        transactions::disconnect(&self.transactions, authority);
    }

    fn cancel_authenticated(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        _request_id: u64,
        target_request_id: u64,
    ) -> NiralisResponse {
        transactions::cancel(&self.transactions, authority, target_request_id)
    }
}

impl<L, U, D> DaemonHandler<L, U, D>
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    #[cfg(test)]
    fn handle_test_authenticated(&self, request: NiralisRequest) -> NiralisResponse {
        static TEST_REQUEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let request_id = TEST_REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let authority = crate::connection::GreeterConnectionAuthority::issue(
            niralis_protocol::GreeterConnectionId::new_for_wire("test-connection".to_owned()),
            1,
            niralis_protocol::SeatId::new_for_wire("seat0".to_owned()),
            0,
            crate::connection::ValidatedPeerIdentity {
                uid: unsafe { libc::getuid() },
                gid: unsafe { libc::getgid() },
                pid: None,
            },
        );
        self.handle_authenticated(&authority, request_id, request)
    }
}

impl<L, U, D> RecoveryAdminHandler for DaemonHandler<L, U, D>
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    fn handle_recovery_admin(
        &self,
        request: niralis_session::RecoveryAdminRequest,
    ) -> std::result::Result<niralis_session::RecoveryAdminResponse, String> {
        self.login_backend
            .recovery_admin(request)
            .map_err(|error| error.to_string())
    }
}

fn discovery_error_response(scope: &str, _error: DiscoveryError) -> NiralisResponse {
    NiralisResponse::Error {
        message: format!("failed to discover {scope}"),
    }
}
