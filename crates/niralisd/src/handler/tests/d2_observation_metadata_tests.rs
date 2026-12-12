use super::*;

#[test]
fn d2_admin_unavailable_backend_is_unknown_and_read_only() {
    use crate::handler::RecoveryAdminHandler;
    let (_temp, catalog, _) = catalog_without_profile();
    let backend = DispatchBackend::default();
    let handler = DaemonHandler::new(
        config_with_supervisor(true),
        backend.clone(),
        StubUserDirectory::default(),
        catalog,
    );
    for _ in 0..2 {
        let result = handler
            .handle_recovery_admin(niralis_session::RecoveryAdminRequest::QueryStartup)
            .unwrap();
        let niralis_session::RecoveryAdminResponse::Startup(state) = result else {
            panic!("startup diagnostic");
        };
        assert_eq!(
            state.capture,
            niralis_session::StartupCaptureStatus::UnknownBackendUnavailable
        );
        assert!(state.boot_id.is_some());
        assert!(state.instance_id.is_some());
    }
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn d2_observation_preserves_user_visibility_and_marks_sessions_unavailable() {
    use crate::handler::RequestHandler;
    use niralis_protocol::{
        NiralisRequest, ObservationRequest, ObservationResult, ProfileAvailability,
    };
    let (_temp, mut catalog, public_id) = catalog_without_profile();
    catalog
        .retain_unavailable_profile(catalog.entries()[0].session_id)
        .unwrap();
    let visible = vec![niralis_protocol::UserInfo {
        uid: 42,
        username: "allowed".into(),
        display_name: "Allowed".into(),
    }];
    let backend = DispatchBackend::default();
    let handler = DaemonHandler::new(
        config_with_supervisor(true),
        backend.clone(),
        StubUserDirectory::with_users(visible.clone()),
        catalog,
    );
    let NiralisResponse::Users { users: admitted } = handler.handle(NiralisRequest::GetUsers)
    else {
        panic!("legacy visibility");
    };
    let ObservationResult::Users { users } =
        handler.handle_observation(ObservationRequest::GetUsers)
    else {
        panic!("observation visibility");
    };
    assert_eq!(users, visible);
    assert_eq!(users, admitted);
    let result = handler.handle_observation(ObservationRequest::GetSessions);
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains("profile.json"));
    assert!(!serialized.contains("lifecycle"));
    assert!(!serialized.contains("socket"));
    let ObservationResult::Sessions { sessions } = result else {
        panic!("sessions");
    };
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session.id, public_id);
    assert_eq!(
        sessions[0].availability,
        ProfileAvailability::RecoveryCaptureBlocked
    );
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}
