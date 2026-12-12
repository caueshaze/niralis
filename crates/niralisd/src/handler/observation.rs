use super::*;
use niralis_protocol::{
    ObservationRequest, ObservationResult, ObservedSession, ProfileAvailability,
};

impl<L: LoginBackend, U: UserDirectory, D: SessionDirectory> DaemonHandler<L, U, D> {
    pub(super) fn observation_metadata(&self, request: ObservationRequest) -> ObservationResult {
        match request {
            ObservationRequest::Status => {
                let profiles = match self.login_backend.startup_capture_state() {
                    Ok(niralis_discovery::ProfileCaptureStartupState::Ready) => {
                        ProfileAvailability::Ready
                    }
                    Ok(niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked) => {
                        ProfileAvailability::RecoveryCaptureBlocked
                    }
                    Err(_) => ProfileAvailability::UnknownBackendUnavailable,
                };
                ObservationResult::Status { profiles }
            }
            ObservationRequest::GetUsers => match self.user_directory.list_users() {
                Ok(users) => ObservationResult::Users { users },
                Err(_) => ObservationResult::Unavailable,
            },
            ObservationRequest::GetSessions => {
                let (Ok(sessions), Ok(unavailable)) = (
                    self.session_directory.list_sessions(),
                    self.session_directory.unavailable_profile_sessions(),
                ) else {
                    return ObservationResult::Unavailable;
                };
                ObservationResult::Sessions {
                    sessions: sessions
                        .into_iter()
                        .map(|session| {
                            let profile = if unavailable.contains(&session.id) {
                                ProfileAvailability::RecoveryCaptureBlocked
                            } else {
                                ProfileAvailability::Ready
                            };
                            ObservedSession {
                                session,
                                availability: profile,
                            }
                        })
                        .collect(),
                }
            }
        }
    }
}
