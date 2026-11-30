use std::sync::atomic::Ordering;
use std::sync::mpsc;

use niralis_discovery::LaunchModeSelector;

use super::profile_support::{binding_from, setup_profile_fixture, test_authority};
use super::support::{CountingLoginBackend, StubUserDirectory};
use crate::config::Config;
use crate::handler::login::{handle_login_with_mode_and_binding, session_unavailable};
use crate::handler::{DaemonHandler, RequestHandler};
use crate::login_backend::LoginBackendError;

#[test]
fn concurrent_reload_replace_and_revoke_at_handler_barrier_reject_before_backend() {
    for action in ["reload", "replace", "revoke"] {
        let fx = setup_profile_fixture();
        let reload_handle = fx.catalog.clone();
        let backend = CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
        let backend_calls = backend.calls.clone();
        let handler = DaemonHandler::new(
            Config::default(),
            backend,
            StubUserDirectory::default(),
            fx.catalog,
        );
        let authority = test_authority();
        let binding = binding_from(&authority);
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (proceed_tx, proceed_rx) = mpsc::sync_channel(0);
        handler.set_pre_consume_hook(move || {
            entered_tx.send(()).unwrap();
            proceed_rx.recv().unwrap();
        });
        super::super::transactions::begin(&handler.transactions, &binding);

        std::thread::scope(|scope| {
            let config_ref = &fx.config;
            let actor = scope.spawn(move || {
                entered_rx.recv().unwrap();
                match action {
                    "reload" => {
                        let _ = reload_handle.reload(config_ref).unwrap();
                    }
                    "replace" => {
                        let _ = reload_handle.replace_authority(config_ref).unwrap();
                    }
                    _ => reload_handle.revoke_authority(),
                }
                proceed_tx.send(()).unwrap();
            });
            let resp = handle_login_with_mode_and_binding(
                &handler,
                "test".into(),
                "pw".into(),
                fx.public_id.clone(),
                LaunchModeSelector::TrustedProfile {
                    profile_id: "niri-direct".into(),
                },
                Some(binding.clone()),
                None,
            );
            assert_eq!(resp, session_unavailable(), "action {action}");
            actor.join().unwrap();
        });
        super::super::transactions::finish(&handler.transactions, &binding, false);
        assert_eq!(backend_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn cancel_and_disconnect_at_handler_barrier_invalidate_precommit_binding() {
    for disconnect in [false, true] {
        let fx = setup_profile_fixture();
        let backend = CountingLoginBackend::fails(LoginBackendError::InfrastructureFailed);
        let backend_calls = backend.calls.clone();
        let handler = DaemonHandler::new(
            Config::default(),
            backend,
            StubUserDirectory::default(),
            fx.catalog,
        );
        let authority = test_authority();
        let binding = binding_from(&authority);
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (proceed_tx, proceed_rx) = mpsc::sync_channel(0);
        handler.set_pre_consume_hook(move || {
            entered_tx.send(()).unwrap();
            proceed_rx.recv().unwrap();
        });
        super::super::transactions::begin(&handler.transactions, &binding);

        std::thread::scope(|scope| {
            let handler_ref = &handler;
            let auth_ref = &authority;
            let canceller = scope.spawn(move || {
                entered_rx.recv().unwrap();
                if disconnect {
                    handler_ref.connection_closed(auth_ref);
                } else {
                    let _ = handler_ref.cancel_authenticated(auth_ref, 2, 1);
                }
                proceed_tx.send(()).unwrap();
            });
            let resp = handle_login_with_mode_and_binding(
                &handler,
                "test".into(),
                "pw".into(),
                fx.public_id.clone(),
                LaunchModeSelector::Traditional,
                Some(binding.clone()),
                None,
            );
            assert_eq!(resp, session_unavailable());
            canceller.join().unwrap();
        });
        super::super::transactions::finish(&handler.transactions, &binding, false);
        assert_eq!(backend_calls.load(Ordering::SeqCst), 0);
    }
}
