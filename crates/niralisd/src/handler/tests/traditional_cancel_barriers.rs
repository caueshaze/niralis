use super::profile_support::{binding_from, test_authority};
use super::support::{
    login_request, StubSessionDirectory, StubUserDirectory, TrackingAuthenticator,
};
use crate::{
    config::Config,
    handler::{transactions, DaemonHandler, RequestHandler},
    login_backend::LocalLoginBackend,
};
use niralis_discovery::{DiscoveryError, ResolvedSessionLaunchSpec, SessionDirectory};
use niralis_protocol::{NiralisResponse, SessionInfo};
use niralis_session::{AttemptCancelPhase, MockSessionLauncher};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

struct BlockedDirectory {
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}
impl SessionDirectory for BlockedDirectory {
    fn list_sessions(&self) -> Result<Vec<SessionInfo>, DiscoveryError> {
        StubSessionDirectory::default().list_sessions()
    }
    fn find_session(&self, id: &str) -> Result<Option<SessionInfo>, DiscoveryError> {
        StubSessionDirectory::default().find_session(id)
    }
    fn resolve_launch_spec(
        &self,
        id: &str,
    ) -> Result<Option<ResolvedSessionLaunchSpec>, DiscoveryError> {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        StubSessionDirectory::default().resolve_launch_spec(id)
    }
}
#[test]
fn cancel_during_traditional_resolution_before_backend_registration_has_no_auth_effects() {
    for disconnect in [false, true] {
        let (entered, rx) = mpsc::sync_channel(0);
        let (release, release_rx) = mpsc::sync_channel(0);
        let auth = TrackingAuthenticator::succeeds();
        let calls = auth.calls.clone();
        let handler = DaemonHandler::new(
            Config::default(),
            LocalLoginBackend::new(auth, MockSessionLauncher),
            StubUserDirectory::default(),
            BlockedDirectory {
                entered,
                release: Mutex::new(release_rx),
            },
        );
        let authority = test_authority();
        let binding = binding_from(&authority);
        std::thread::scope(|scope| {
            let task = scope.spawn(|| {
                handler.handle_authenticated(&authority, 1, login_request("test", "niri"))
            });
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let state = transactions::attempt(&handler.transactions, &binding).unwrap();
            if disconnect {
                handler.connection_closed(&authority);
            } else {
                handler.cancel_authenticated(&authority, 2, 1);
            }
            assert_eq!(state.phase(), AttemptCancelPhase::CancelAccepted);
            assert!(transactions::attempt(&handler.transactions, &binding).is_some());
            release.send(()).unwrap();
            assert!(!matches!(
                task.join().unwrap(),
                NiralisResponse::LoginOk { .. }
            ));
            assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
        });
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
