use super::support::{CountingLoginBackend, StubUserDirectory};
use crate::config::Config;
use crate::handler::login::{handle_login_with_mode_and_binding, session_unavailable};
use crate::handler::DaemonHandler;
use crate::login_backend::LoginBackendError;
use niralis_discovery::{
    DiscoveryError, LaunchModeSelector, ResolvedSessionLaunchSpec, SessionDirectory,
};
use niralis_protocol::SessionInfo;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct CountingDirectory(Arc<AtomicUsize>);
impl SessionDirectory for CountingDirectory {
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
        Ok(Vec::new())
    }
    fn find_session(&self, _: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        Ok(None)
    }
    fn resolve_launch_spec(
        &self,
        _: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
    fn resolve_session_launch(
        &self,
        _: &str,
        _: &LaunchModeSelector,
    ) -> Result<Option<niralis_discovery::ResolvedSessionLaunch>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

#[test]
fn real_entry_blocks_concurrent_profile_requests_before_any_resolution() {
    let resolves = Arc::new(AtomicUsize::new(0));
    let backend = CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
    let calls = backend.calls.clone();
    let handler = DaemonHandler::new(
        Config::default(),
        backend,
        StubUserDirectory::default(),
        CountingDirectory(resolves.clone()),
    );
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let h = &handler;
            scope.spawn(move || {
                assert_eq!(
                    handle_login_with_mode_and_binding(
                        h,
                        "test".into(),
                        "pw".into(),
                        "session".into(),
                        LaunchModeSelector::TrustedProfile {
                            profile_id: "profile".into()
                        },
                        None,
                        None
                    ),
                    session_unavailable()
                );
            });
        }
    });
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // Reusing the same request identity after transaction completion must not
    // turn an absent supervisor into authority for a reconnect/retry.
    let authority = super::profile_support::test_authority();
    let binding = super::profile_support::binding_from(&authority);
    for _ in 0..2 {
        super::super::transactions::begin(&handler.transactions, &binding).unwrap();
        assert_eq!(
            handle_login_with_mode_and_binding(
                &handler,
                "test".into(),
                "pw".into(),
                "session".into(),
                LaunchModeSelector::TrustedProfile {
                    profile_id: "profile".into()
                },
                Some(binding.clone()),
                None
            ),
            session_unavailable()
        );
        super::super::transactions::finish(&handler.transactions, &binding, false);
    }
    let mut reconnected = binding.clone();
    reconnected.connection_id = "conn-reconnected".to_string();
    reconnected.connection_epoch += 1;
    super::super::transactions::begin(&handler.transactions, &reconnected).unwrap();
    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            "session".into(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "profile".into()
            },
            Some(reconnected.clone()),
            None
        ),
        session_unavailable()
    );
    super::super::transactions::finish(&handler.transactions, &reconnected, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
    let _ = handle_login_with_mode_and_binding(
        &handler,
        "test".into(),
        "pw".into(),
        "session".into(),
        LaunchModeSelector::Traditional,
        None,
        None,
    );
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[test]
fn injected_prestarted_process_reaches_real_entry_once_under_concurrency() {
    use crate::login_backend::{LoginAttempt, LoginBackend};
    use niralis_session::{LoginRequestBinding, StartedSession};
    struct Backend;
    impl LoginBackend for Backend {
        fn login(&self, _: LoginAttempt) -> Result<StartedSession, LoginBackendError> {
            Err(LoginBackendError::InfrastructureFailed)
        }
        fn seat_generation(&self, _: &str) -> Option<u64> {
            Some(9)
        }
    }
    let executable = std::env::var_os("NIRALIS_I1C_FIXTURE_BIN")
        .expect("fixture path is supplied explicitly by test runner");
    // This occurs before constructing the directory and before any test capture.
    let child = niralis_session::profile_supervisor_candidate::prestart_fixture(
        std::path::Path::new(&executable),
    )
    .unwrap();
    let child_pid = child.pid().unwrap();
    let coordinator = crate::profile_supervisor::ProfileSupervisorCoordinator::from_fixture(child);
    let resolves = Arc::new(AtomicUsize::new(0));
    let handler = DaemonHandler::new_with_profile_supervisor(
        Config::default(),
        Backend,
        StubUserDirectory::default(),
        CountingDirectory(resolves.clone()),
        coordinator,
    );
    let bindings: Vec<_> = (1..=8)
        .map(|i| LoginRequestBinding {
            connection_id: format!("fixture-{i}"),
            connection_epoch: 1,
            request_id: i,
            seat: "seat0".into(),
        })
        .collect();
    for binding in &bindings {
        super::super::transactions::begin(&handler.transactions, binding).unwrap();
    }
    std::thread::scope(|scope| {
        for binding in &bindings {
            let h = &handler;
            scope.spawn(move || {
                assert_eq!(
                    handle_login_with_mode_and_binding(
                        h,
                        "test".into(),
                        "pw".into(),
                        "session".into(),
                        LaunchModeSelector::TrustedProfile {
                            profile_id: "profile".into()
                        },
                        Some(binding.clone()),
                        None
                    ),
                    session_unavailable()
                );
            });
        }
    });
    // Exactly one transaction bound the process and reached resolution. The
    // directory returns None; no profile executable or authority is delivered.
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
    for binding in &bindings {
        super::super::transactions::finish(&handler.transactions, binding, false);
    }
    // S3 fallthrough: a bound attempt that never runs the arbiter finishes
    // Failed, tearing the child down fail-closed instead of leaking it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while unsafe { libc::kill(child_pid as i32, 0) } == 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(unsafe { libc::kill(child_pid as i32, 0) }, -1);
    let retry = LoginRequestBinding {
        connection_id: "retry-after-death".into(),
        connection_epoch: 2,
        request_id: 99,
        seat: "seat0".into(),
    };
    super::super::transactions::begin(&handler.transactions, &retry).unwrap();
    assert_eq!(
        handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            "session".into(),
            LaunchModeSelector::TrustedProfile {
                profile_id: "profile".into()
            },
            Some(retry.clone()),
            None
        ),
        session_unavailable()
    );
    super::super::transactions::finish(&handler.transactions, &retry, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "supervisor-test-fixtures")]
#[cfg(test)]
#[path = "profile_pre_capture_guard_integrated_capture_tests.rs"]
mod profile_pre_capture_guard_integrated_capture_tests;
#[cfg(feature = "supervisor-test-fixtures")]
#[cfg(test)]
#[path = "profile_pre_capture_guard_supervisor_gate_tests.rs"]
mod profile_pre_capture_guard_supervisor_gate_tests;
