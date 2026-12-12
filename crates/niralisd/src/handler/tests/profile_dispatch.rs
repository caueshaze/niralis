//! Regression for the productive login entry: `handle_login_with_binding`
//! must dispatch `TrustedProfile` only under the explicit supervisor opt-in
//! plus a registered profile, and must never silently downgrade such a
//! session to Traditional. The default (unsealed) coordinator refuses the
//! TrustedProfile preflight, so dispatch is observed as: Traditional reaches
//! `login()`, TrustedProfile/dispatch-error never does.
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use niralis_discovery::SessionCatalog;
use niralis_protocol::NiralisResponse;
use niralis_session::{LoginRequestBinding, StartedSession};

use super::profile_support::{binding_from, setup_profile_fixture, test_authority};
use super::support::StubUserDirectory;
use crate::config::{Config, ProfileSupervisorConfig};
use crate::handler::login::session_unavailable;
use crate::handler::DaemonHandler;
use crate::login_backend::{LoginAttempt, LoginBackend, LoginBackendError};

#[derive(Clone, Default)]
struct DispatchBackend {
    traditional_calls: Arc<AtomicUsize>,
    handoff_calls: Arc<AtomicUsize>,
}

impl LoginBackend for DispatchBackend {
    fn login(&self, _attempt: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
        self.traditional_calls.fetch_add(1, Ordering::SeqCst);
        Err(LoginBackendError::InfrastructureFailed)
    }

    fn login_with_profile_handoff(
        &self,
        _attempt: LoginAttempt,
        _handoff: niralis_session::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> Result<StartedSession, LoginBackendError> {
        self.handoff_calls.fetch_add(1, Ordering::SeqCst);
        Err(LoginBackendError::InfrastructureFailed)
    }

    fn seat_generation(&self, _seat: &str) -> Option<u64> {
        Some(3)
    }
}

fn config_with_supervisor(enabled: bool) -> Config {
    Config {
        profile_supervisor: Some(ProfileSupervisorConfig {
            executable: "/usr/libexec/niralis-profile-supervisor".into(),
            uid: 999,
            gid: 999,
            enabled,
            capability_owner: "/usr/libexec/niralis-capability-owner".into(),
            profiles: Vec::new(),
        }),
        ..Config::default()
    }
}

fn run_with_binding(
    config: Config,
    catalog: SessionCatalog,
    public_id: &str,
) -> (NiralisResponse, DispatchBackend) {
    let backend = DispatchBackend::default();
    let handler = DaemonHandler::new(
        config,
        backend.clone(),
        StubUserDirectory::default(),
        catalog,
    );
    let binding: LoginRequestBinding = binding_from(&test_authority());
    crate::handler::transactions::begin(&handler.transactions, &binding).unwrap();
    let response = super::super::login::handle_login_with_binding(
        &handler,
        "test".into(),
        "pw".into(),
        public_id.to_owned(),
        Some(binding),
        None,
    );
    (response, backend)
}

fn catalog_without_profile() -> (tempfile::TempDir, SessionCatalog, String) {
    let temp = tempfile::tempdir().unwrap();
    let desktop = temp.path().join("desktop");
    std::fs::write(&desktop, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&desktop, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        temp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=desktop --desktop\n",
    )
    .unwrap();
    let config = niralis_discovery::SessionDiscoveryConfig {
        wayland_dirs: vec![temp.path().to_owned()],
        include_x11: false,
        x11_dirs: vec![],
        exec_search_path: vec![temp.path().to_owned()],
        source_trust: niralis_discovery::SessionSourceTrustPolicy::Permissive,
    };
    let catalog = niralis_discovery::DesktopSessionDirectory::new(config)
        .load_catalog()
        .unwrap();
    let public_id = catalog.entries()[0].session.id.clone();
    (temp, catalog, public_id)
}

#[test]
fn enabled_registered_profile_dispatches_trusted_profile_not_traditional() {
    let fx = setup_profile_fixture();
    let (response, backend) =
        run_with_binding(config_with_supervisor(true), fx.catalog, &fx.public_id);
    assert_eq!(response, session_unavailable());
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn disabled_supervisor_preserves_traditional_even_with_registered_profile() {
    let fx = setup_profile_fixture();
    let (_response, backend) =
        run_with_binding(config_with_supervisor(false), fx.catalog, &fx.public_id);
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn enabled_without_registered_profile_preserves_traditional() {
    let (_temp, catalog, public_id) = catalog_without_profile();
    let (_response, backend) = run_with_binding(config_with_supervisor(true), catalog, &public_id);
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn duplicate_profile_registration_fails_closed_without_backend() {
    let mut fx = setup_profile_fixture();
    let session = fx.catalog.entries()[0].session_id;
    let exe = fx._temp.path().join("compositor");
    let exe_json = serde_json::to_string(exe.to_str().unwrap()).unwrap();
    let second = fx._temp.path().join("niri-second-profile.json");
    std::fs::write(
        &second,
        format!(
            r#"{{"version":1,"id":"niri-second","executable":{exe_json},"argv":[{exe_json}]}}"#
        ),
    )
    .unwrap();
    fx.catalog
        .register_trusted_profile_with_fixture(session, &second, fx._temp.path())
        .unwrap();
    let (response, backend) =
        run_with_binding(config_with_supervisor(true), fx.catalog, &fx.public_id);
    assert_eq!(response, session_unavailable());
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn d2_unavailable_profile_refuses_before_backend() {
    let (_temp, mut catalog, public_id) = catalog_without_profile();
    catalog
        .retain_unavailable_profile(catalog.entries()[0].session_id)
        .unwrap();
    let (response, backend) = run_with_binding(config_with_supervisor(true), catalog, &public_id);
    assert_eq!(response, session_unavailable());
    assert_eq!(backend.traditional_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.handoff_calls.load(Ordering::SeqCst), 0);
}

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
