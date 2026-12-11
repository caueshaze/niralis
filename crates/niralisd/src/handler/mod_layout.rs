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

#[path = "discovery_error.rs"]
mod discovery_error;

use discovery_error::discovery_error_response;
