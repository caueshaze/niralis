use super::failpoint::*;
use super::*;
use std::sync::mpsc;
use std::time::Duration;

fn advance_all(store: &mut PreCommitRuntimeStore, id: &str, attempt: u64, seat: &str) {
    let pid = std::process::id();
    let b = store.create_reserved(id, attempt, seat, 2).unwrap();
    let b = store
        .update_stage(b, "worker_attached", Some(id), Some(pid))
        .unwrap();
    let b = store
        .update_stage(b, "authentication_inflight", None, None)
        .unwrap();
    let b = store.update_stage(b, "authenticated", None, None).unwrap();
    let b = store
        .update_stage(b, "preparing_launch", None, None)
        .unwrap();
    store.remove(&b).unwrap();
}

#[test]
fn r_v1313_3_failpoint_isolated_by_instance_and_transaction_identity() {
    let root_a = tempfile::tempdir().unwrap();
    let root_b = tempfile::tempdir().unwrap();
    let mut store_a =
        PreCommitRuntimeStore::open(root_a.path().join("r"), root_a.path().join("l")).unwrap();
    let mut store_b =
        PreCommitRuntimeStore::open(root_b.path().join("r"), root_b.path().join("l")).unwrap();
    let controller = store_a.arm_persistence_failpoint_for_test(
        PreCommitFailpointTarget {
            seat: "seat0".into(),
            expected_seat_generation: 2,
            expected_admission_attempt_id: 1,
            expected_lifecycle_id: None,
            target_stage: "preparing_launch",
            target_sequence: 4,
        },
        Duration::from_secs(2),
    );
    advance_all(&mut store_a, "div-seat", 1, "seat1");
    advance_all(&mut store_a, "div-attempt", 99, "seat0");
    advance_all(&mut store_b, "other-store", 1, "seat0");

    let pid = std::process::id();
    let b = store_a.create_reserved("match-1", 1, "seat0", 2).unwrap();
    let b = store_a
        .update_stage(b, "worker_attached", Some("match-1"), Some(pid))
        .unwrap();
    let b = store_a
        .update_stage(b, "authentication_inflight", None, None)
        .unwrap();
    let b = store_a
        .update_stage(b, "authenticated", None, None)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(store_a.update_stage(b, "preparing_launch", None, None));
    });
    let hit = controller.wait_hit(Duration::from_secs(2)).unwrap();
    assert_eq!(hit.record.lifecycle_id, "match-1");
    controller
        .decide(PreCommitFailpointDisposition::InjectEio)
        .unwrap();
    let err = rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EIO));
}
