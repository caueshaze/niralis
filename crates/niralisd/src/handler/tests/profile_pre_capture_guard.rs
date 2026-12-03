use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use niralis_discovery::{DiscoveryError, LaunchModeSelector, ResolvedSessionLaunchSpec, SessionDirectory};
use niralis_protocol::SessionInfo;
use super::support::{CountingLoginBackend, StubUserDirectory};
use crate::config::Config;
use crate::handler::DaemonHandler;
use crate::handler::login::{handle_login_with_mode_and_binding, session_unavailable};
use crate::login_backend::LoginBackendError;

struct CountingDirectory(Arc<AtomicUsize>);
impl SessionDirectory for CountingDirectory {
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> { Ok(Vec::new()) }
    fn find_session(&self, _: &str) -> Result<Option<SessionInfo>, DiscoveryError> { Ok(None) }
    fn resolve_launch_spec(&self, _: &str) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst); Ok(None)
    }
    fn resolve_session_launch(&self, _: &str, _: &LaunchModeSelector) -> Result<Option<niralis_discovery::ResolvedSessionLaunch>, DiscoveryError> {
        self.0.fetch_add(1, Ordering::SeqCst); Ok(None)
    }
}

#[test]
fn real_entry_blocks_concurrent_profile_requests_before_any_resolution() {
    let resolves = Arc::new(AtomicUsize::new(0));
    let backend = CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
    let calls = backend.calls.clone();
    let handler = DaemonHandler::new(Config::default(), backend, StubUserDirectory::default(), CountingDirectory(resolves.clone()));
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let h = &handler;
            scope.spawn(move || {
                assert_eq!(handle_login_with_mode_and_binding(h, "test".into(), "pw".into(), "session".into(),
                    LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, None, None), session_unavailable());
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
        assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
            LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(binding.clone()), None), session_unavailable());
        super::super::transactions::finish(&handler.transactions, &binding, false);
    }
    let mut reconnected = binding.clone();
    reconnected.connection_id = "conn-reconnected".to_string();
    reconnected.connection_epoch += 1;
    super::super::transactions::begin(&handler.transactions, &reconnected).unwrap();
    assert_eq!(handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(),
        LaunchModeSelector::TrustedProfile { profile_id: "profile".into() }, Some(reconnected.clone()), None), session_unavailable());
    super::super::transactions::finish(&handler.transactions, &reconnected, false);
    assert_eq!(resolves.load(Ordering::SeqCst), 0);
    let _ = handle_login_with_mode_and_binding(&handler, "test".into(), "pw".into(), "session".into(), LaunchModeSelector::Traditional, None, None);
    assert_eq!(resolves.load(Ordering::SeqCst), 1);
}
