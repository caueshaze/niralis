use std::os::unix::fs::PermissionsExt;

use niralis_auth::MockAuthenticator;
use niralis_discovery::{
    DesktopSessionDirectory, SessionDiscoveryConfig, SessionSourceTrustPolicy,
};
use niralis_protocol::{NiralisRequest, NiralisResponse};
use niralis_session::MockSessionLauncher;

use super::support::{login_request, StubUserDirectory};
use crate::config::Config;
use crate::handler::{DaemonHandler, RequestHandler};
use crate::login_backend::LocalLoginBackend;

#[test]
fn real_catalog_status_and_login_share_public_id() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = tmp.path().join("niri");
    std::fs::write(&exe, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        tmp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=niri\n",
    )
    .unwrap();
    let directory = DesktopSessionDirectory::new(SessionDiscoveryConfig {
        wayland_dirs: vec![tmp.path().to_owned()],
        include_x11: false,
        x11_dirs: vec![],
        exec_search_path: vec![tmp.path().to_owned()],
        source_trust: SessionSourceTrustPolicy::Permissive,
    });
    let catalog = directory.load_catalog().unwrap();
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(MockAuthenticator, MockSessionLauncher),
        StubUserDirectory::default(),
        catalog,
    );
    let NiralisResponse::Sessions { sessions } = handler.handle(NiralisRequest::GetSessions) else {
        panic!("missing catalog")
    };
    let NiralisResponse::Status { status } = handler.handle(NiralisRequest::Status) else {
        panic!("missing status")
    };
    assert_eq!(status.configured_default_session, "niri");
    assert_eq!(
        status.default_session.as_deref(),
        Some(sessions[0].id.as_str())
    );
    assert_ne!(sessions[0].id, "niri");
    assert!(matches!(
        handler.handle(login_request("test", &sessions[0].id)),
        NiralisResponse::LoginOk { .. }
    ));
    assert!(matches!(
        handler.handle(login_request("test", "niri")),
        NiralisResponse::SessionUnavailable { .. }
    ));
    assert!(matches!(
        handler.handle(login_request("test", "invalid")),
        NiralisResponse::SessionUnavailable { .. }
    ));
}

#[test]
fn absent_configured_default_is_explicitly_unavailable() {
    let tmp = tempfile::tempdir().unwrap();
    let directory = DesktopSessionDirectory::new(SessionDiscoveryConfig {
        wayland_dirs: vec![tmp.path().to_owned()],
        include_x11: false,
        x11_dirs: vec![],
        exec_search_path: vec![],
        source_trust: SessionSourceTrustPolicy::Permissive,
    });
    let handler = DaemonHandler::new(
        Config::default(),
        LocalLoginBackend::new(MockAuthenticator, MockSessionLauncher),
        StubUserDirectory::default(),
        directory.load_catalog().unwrap(),
    );
    let NiralisResponse::Status { status } = handler.handle(NiralisRequest::Status) else {
        panic!("missing status")
    };
    assert_eq!(status.configured_default_session, "niri");
    assert_eq!(status.default_session, None);
}
