use super::*;
use crate::launcher::recovery::{SupervisorFixtureBoundaryMode, SupervisorFixtureRecoveryProvider};
use niralis_protocol::{SessionInfo, SessionKind};
use std::process::Command;

fn exercise(payload: bool, quarantine: bool) {
    let temp = tempfile::tempdir().unwrap();
    let admission_dir = temp.path().join("admission");
    let store = Arc::new(Mutex::new(
        PreCommitRuntimeStore::open(&admission_dir, temp.path().join("admission.lock")).unwrap(),
    ));
    let ledger_dir = temp.path().join("recovery");
    let ledger = Arc::new(Mutex::new(
        PersistentRecoveryLedger::open(&ledger_dir, temp.path().join("recovery.lock")).unwrap(),
    ));
    let mut fixture = SupervisorFixtureRecoveryProvider::successful();
    if quarantine {
        fixture.mode = SupervisorFixtureBoundaryMode::Replacement;
    }
    let mut state = SupervisorLoopState::new(
        SeatRegistry::default(),
        Arc::new(fixture),
        Arc::new(LinuxRecoveryAdminHost),
        Some(ledger),
        Some(store),
    );
    let lease = state
        .reserve_seat("seat0".into(), "v129-life".into())
        .unwrap();
    assert!(admission_dir.join("v129-life.json").exists());
    let child = Arc::new(Mutex::new(
        Command::new("/bin/sleep").arg("30").spawn().unwrap(),
    ));
    let pid = child.lock().unwrap().id();
    let session = StartedSession {
        username: "fixture-user".into(),
        session: SessionInfo {
            id: "niri".into(),
            name: "Niri".into(),
            kind: SessionKind::Wayland,
        },
    };
    let pending = state
        .begin_pending(lease, pid, std::process::id(), session, child.clone())
        .unwrap();
    if payload {
        let identity = crate::PayloadScopeIdentity {
            unit_name: "niralis-payload-0123456789abcdef0123456789abcdef.scope".into(),
            invocation_id: "0123456789abcdef0123456789abcdef".into(),
            expected_uid: 1000,
            logind_session_id: crate::LogindSessionId::new("c1".into()).unwrap(),
        };
        state
            .record_prepared_scope(
                "seat0".into(),
                "v129-life".into(),
                pid,
                std::process::id(),
                identity.clone(),
                "nonce".into(),
            )
            .unwrap();
        // The fixture scope is not a real pinned Linux boundary and must not
        // become authority, even if the matching record exists on disk.
        state.pending[0].capability_attempt = true;
        assert!(state
            .revalidate_prepared_scope(
                "seat0",
                "v129-life",
                (pid, std::process::id(), 1),
                &identity,
                "wrong"
            )
            .is_err());
        assert!(state
            .revalidate_prepared_scope(
                "seat0",
                "v129-life",
                (pid, std::process::id(), 1),
                &identity,
                "nonce"
            )
            .is_err());
        let mut changed = identity.clone();
        changed.invocation_id = "ffffffffffffffffffffffffffffffff".into();
        assert!(state
            .revalidate_prepared_scope(
                "seat0",
                "v129-life",
                (pid, std::process::id(), 1),
                &changed,
                "nonce"
            )
            .is_err());
        state.pending[0].capability_attempt = false;
    }
    if payload {
        assert_eq!(
            state
                .ledger
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .records()
                .count(),
            1
        );
    }
    let status = {
        let mut child = child.lock().unwrap();
        child.kill().unwrap();
        child.wait().unwrap()
    };
    let result = state.abort_pending(pending, false, Some(status));
    if quarantine {
        assert!(result.is_err());
        assert!(admission_dir.join("v129-life.json").exists());
        assert!(!state.admission.is_free("seat0"));
        assert_eq!(
            state
                .ledger
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .records()
                .count(),
            1
        );
    } else {
        result.unwrap();
        assert!(!admission_dir.join("v129-life.json").exists());
        assert!(state.admission.is_free("seat0"));
        assert_eq!(
            state
                .ledger
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .records()
                .count(),
            0
        );
    }
}

#[test]
fn pre_payload_worker_death_removes_exact_admission_record() {
    exercise(false, false);
}
#[test]
fn prepared_payload_worker_death_removes_exact_admission_record() {
    exercise(true, false);
}
#[test]
fn uncertain_payload_recovery_preserves_admission_record_and_quarantines() {
    exercise(true, true);
}

include!("v129_recovery_layout.rs");
