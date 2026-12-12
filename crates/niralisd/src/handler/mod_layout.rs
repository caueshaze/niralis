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
        if matches!(request, niralis_session::RecoveryAdminRequest::QueryStartup) {
            use niralis_session::{StartupCaptureStatus, StartupDiagnostics, RecoveryAdminResponse, CaptureFenceScope};
            let capture = match self.login_backend.startup_capture_state() {
                Ok(niralis_discovery::ProfileCaptureStartupState::Ready) => StartupCaptureStatus::Clear,
                Ok(niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked) => StartupCaptureStatus::RecoveryCaptureBlocked,
                Err(_) => StartupCaptureStatus::UnknownBackendUnavailable,
            };
            let unavailable_profiles = self.config.profile_supervisor.as_ref().filter(|s| s.enabled)
                .map(|s| s.profiles.iter().filter(|_| capture != StartupCaptureStatus::Clear).map(|p| p.session.clone()).collect()).unwrap_or_default();
            return Ok(RecoveryAdminResponse::Startup(StartupDiagnostics {
                boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_owned()),
                instance_id: crate::server::daemon_generation().ok(),
                capture, fence_scope: CaptureFenceScope::ProcessGlobal, unavailable_profiles,
            }));
        }
        self.login_backend
            .recovery_admin(request)
            .map_err(|error| error.to_string())
    }
}

#[path = "discovery_error.rs"]
mod discovery_error;

use discovery_error::discovery_error_response;
