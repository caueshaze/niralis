use std::os::unix::fs::PermissionsExt;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use niralis_discovery::{
    DesktopSessionDirectory, LaunchModeSelector, PreparedLaunchPayload, PreparedSessionLaunch,
    SessionCatalog, SessionDirectory, SessionDiscoveryConfig, SessionSourceTrustPolicy,
};
use niralis_protocol::{GreeterConnectionId, SeatId};
use niralis_session::{LoginRequestBinding, StartedSession};

use crate::connection::{GreeterConnectionAuthority, ValidatedPeerIdentity};
use crate::handler::transactions::TransactionTable;
use crate::handler::LaunchBindingContext;
use crate::login_backend::{LoginAttempt, LoginBackend, LoginBackendError};

pub(super) struct ProfileFixture {
    pub(super) _temp: tempfile::TempDir,
    pub(super) config: SessionDiscoveryConfig,
    pub(super) catalog: SessionCatalog,
    pub(super) public_id: String,
    pub(super) prepared: PreparedSessionLaunch,
}

pub(super) fn setup_profile_fixture() -> ProfileFixture {
    let temp = tempfile::tempdir().unwrap();
    let desktop_exe = temp.path().join("desktop");
    std::fs::write(&desktop_exe, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&desktop_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profile_exe = temp.path().join("compositor");
    std::fs::write(&profile_exe, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&profile_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        temp.path().join("niri.desktop"),
        "[Desktop Entry]\nType=Application\nName=Niri\nExec=desktop --desktop\n",
    )
    .unwrap();
    let profile_path = temp.path().join("niri-profile.json");
    let exe_str = serde_json::to_string(profile_exe.to_str().unwrap()).unwrap();
    std::fs::write(
        &profile_path,
        format!(
            r#"{{"version":1,"id":"niri-direct","executable":{exe_str},"argv":[{exe_str},"arg with spaces"]}}"#
        ),
    )
    .unwrap();
    let config = SessionDiscoveryConfig {
        wayland_dirs: vec![temp.path().to_owned()],
        include_x11: false,
        x11_dirs: vec![],
        exec_search_path: vec![temp.path().to_owned()],
        source_trust: SessionSourceTrustPolicy::Permissive,
    };
    let mut catalog = DesktopSessionDirectory::new(config.clone())
        .load_catalog()
        .unwrap();
    let session = catalog.entries()[0].session_id;
    let public_id = catalog.entries()[0].session.id.clone();
    catalog
        .register_trusted_profile_with_fixture(session, &profile_path, temp.path())
        .unwrap();
    let resolved = catalog
        .resolve_session_launch(
            &public_id,
            &LaunchModeSelector::TrustedProfile {
                profile_id: "niri-direct".into(),
            },
        )
        .unwrap()
        .unwrap();
    let PreparedLaunchPayload::TrustedProfile {
        prepared_launch, ..
    } = resolved.payload
    else {
        panic!("expected trusted profile payload");
    };
    ProfileFixture {
        _temp: temp,
        config,
        catalog,
        public_id,
        prepared: prepared_launch,
    }
}

pub(super) fn binding(request_id: u64) -> LoginRequestBinding {
    LoginRequestBinding {
        connection_id: "conn-1".into(),
        connection_epoch: 7,
        request_id,
        seat: "seat0".into(),
    }
}

pub(super) fn context(public_session_id: &str) -> LaunchBindingContext {
    LaunchBindingContext {
        attempt_id: 42,
        seat_generation: Some(3),
        public_session_id: public_session_id.to_owned(),
    }
}

pub(super) fn test_authority() -> GreeterConnectionAuthority {
    GreeterConnectionAuthority::issue(
        GreeterConnectionId::new_for_wire("conn-profile-1".to_owned()),
        1,
        SeatId::new_for_wire("seat0".to_owned()),
        0,
        ValidatedPeerIdentity {
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            pid: None,
        },
    )
}

pub(super) fn binding_from(auth: &GreeterConnectionAuthority) -> LoginRequestBinding {
    LoginRequestBinding {
        connection_id: auth.connection_id().as_str().to_owned(),
        connection_epoch: auth.connection_epoch(),
        request_id: 1,
        seat: auth.seat().as_str().to_owned(),
    }
}

#[derive(Clone)]
pub(super) struct ProbeLoginBackend {
    pub(super) calls: Arc<AtomicUsize>,
    pub(super) cancel_calls: Arc<AtomicUsize>,
    pub(super) table: Option<TransactionTable>,
    pub(super) result: Result<StartedSession, LoginBackendError>,
}

impl ProbeLoginBackend {
    pub(super) fn new(
        table: Option<TransactionTable>,
        result: Result<StartedSession, LoginBackendError>,
    ) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            cancel_calls: Arc::new(AtomicUsize::new(0)),
            table,
            result,
        }
    }
}

impl LoginBackend for ProbeLoginBackend {
    fn login(&self, _attempt: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }

    fn cancel_login(&self, _binding: &LoginRequestBinding) -> bool {
        if let Some(table) = self.table.as_ref() {
            // Proves `cancel_login` is invoked without holding the TransactionTable lock.
            drop(table.lock().expect("TransactionTable lock must be free"));
        }
        self.cancel_calls.fetch_add(1, Ordering::SeqCst);
        true
    }
}
