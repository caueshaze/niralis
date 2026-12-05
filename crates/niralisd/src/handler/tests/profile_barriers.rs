use std::sync::atomic::Ordering;
use std::sync::mpsc;

use niralis_discovery::LaunchModeSelector;

use super::profile_support::{
    binding_from, setup_profile_fixture, test_authority, ProbeLoginBackend,
};
use super::support::{CountingLoginBackend, StubUserDirectory};
use crate::config::Config;
// Exercise the existing post-preflight transaction contracts directly; the
// real profile entry is independently tested to fail before resolution.
use crate::handler::login::{
    handle_login_after_supervisor_preflight_for_test as handle_login_with_mode_and_binding,
    session_unavailable,
};
use crate::handler::{DaemonHandler, RequestHandler};
use crate::login_backend::LoginBackendError;

fn run_catalog_barrier(post_consume: bool, profile_mode: bool, action: &str) {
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
    let hook = move || {
        entered_tx.send(()).unwrap();
        proceed_rx.recv().unwrap();
    };
    if post_consume {
        handler.set_post_consume_hook(hook);
    } else {
        handler.set_pre_consume_hook(hook);
    }
    super::super::transactions::begin(&handler.transactions, &binding).unwrap();

    std::thread::scope(|scope| {
        let config_ref = &fx.config;
        let actor = scope.spawn(move || {
            entered_rx.recv().unwrap();
            match action {
                "reload" => {
                    let _ = reload_handle.reload(config_ref).unwrap();
                    assert!(reload_handle.revoke_authority().is_err());
                }
                "replace" => {
                    let _ = reload_handle.replace_authority(config_ref).unwrap();
                    assert!(reload_handle.revoke_authority().is_err());
                }
                _ => reload_handle.revoke_authority().unwrap(),
            }
            proceed_tx.send(()).unwrap();
        });
        let selector = if profile_mode {
            LaunchModeSelector::TrustedProfile {
                profile_id: "niri-direct".into(),
            }
        } else {
            LaunchModeSelector::Traditional
        };
        let resp = handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            fx.public_id.clone(),
            selector,
            Some(binding.clone()),
            None,
        );
        assert_eq!(resp, session_unavailable(), "post={post_consume} {action}");
        actor.join().unwrap();
    });
    super::super::transactions::finish(&handler.transactions, &binding, false);
    assert_eq!(backend_calls.load(Ordering::SeqCst), 0);
}

fn run_cancel_barrier(post_consume: bool, profile_mode: bool, disconnect: bool) {
    let fx = setup_profile_fixture();
    let backend = ProbeLoginBackend::new(None, Err(LoginBackendError::InfrastructureFailed));
    let handler = DaemonHandler::new(
        Config::default(),
        backend,
        StubUserDirectory::default(),
        fx.catalog,
    );
    let table_copy = handler.transactions.clone();
    let backend_calls = handler.login_backend.calls.clone();
    let cancel_calls = handler.login_backend.cancel_calls.clone();
    let authority = test_authority();
    let binding = binding_from(&authority);
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (proceed_tx, proceed_rx) = mpsc::sync_channel(0);
    let hook = move || {
        entered_tx.send(()).unwrap();
        proceed_rx.recv().unwrap();
    };
    if post_consume {
        handler.set_post_consume_hook(hook);
    } else {
        handler.set_pre_consume_hook(hook);
    }
    super::super::transactions::begin(&handler.transactions, &binding).unwrap();

    std::thread::scope(|scope| {
        let handler_ref = &handler;
        let auth_ref = &authority;
        let canceller = scope.spawn(move || {
            entered_rx.recv().unwrap();
            if disconnect {
                handler_ref.connection_closed(auth_ref);
                assert!(table_copy.lock().is_ok());
            } else {
                let _ = handler_ref.cancel_authenticated(auth_ref, 2, 1);
            }
            proceed_tx.send(()).unwrap();
        });
        let selector = if profile_mode {
            LaunchModeSelector::TrustedProfile {
                profile_id: "niri-direct".into(),
            }
        } else {
            LaunchModeSelector::Traditional
        };
        let resp = handle_login_with_mode_and_binding(
            &handler,
            "test".into(),
            "pw".into(),
            fx.public_id.clone(),
            selector,
            Some(binding.clone()),
            None,
        );
        assert_eq!(resp, session_unavailable());
        canceller.join().unwrap();
    });
    assert!(!super::super::transactions::finish(
        &handler.transactions,
        &binding,
        true
    ));
    assert_eq!(backend_calls.load(Ordering::SeqCst), 0);
    // The table now signals the shared attempt even before backend registration;
    // no backend callback is needed to invalidate the binding.
    assert_eq!(cancel_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn concurrent_reload_replace_and_revoke_at_handler_barrier_reject_before_backend() {
    for profile_mode in [false, true] {
        for action in ["reload", "replace", "revoke"] {
            run_catalog_barrier(false, profile_mode, action);
            run_catalog_barrier(true, profile_mode, action);
        }
    }
}

#[test]
fn cancel_and_disconnect_at_handler_barrier_invalidate_precommit_binding() {
    for profile_mode in [false, true] {
        for disconnect in [false, true] {
            run_cancel_barrier(false, profile_mode, disconnect);
            run_cancel_barrier(true, profile_mode, disconnect);
        }
    }
}
