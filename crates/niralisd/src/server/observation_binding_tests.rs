use super::*;
#[test]
fn d2_observer_checks_binding_sequence_request_ids_and_resource_limits() {
    for field in [
        "seat",
        "connection_id",
        "connection_epoch",
        "sequence",
        "request_id",
        "payload_len",
        "protocol_version",
    ] {
        let handler = ObserverHandler::new();
        let (mut client, task) = pair(&handler, false);
        let hello = hello(&mut client);
        let mut frame = request(&hello, "status", 1, 1);
        frame[field] = if ["seat", "connection_id"].contains(&field) {
            serde_json::json!("foreign")
        } else {
            serde_json::json!(0)
        };
        write_json_line(&mut client, &frame).unwrap();
        assert!(read_frame(&mut client).is_err());
        drop(client);
        assert!(task.join().unwrap().is_err());
        assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
    }
    for duplicate_id in [false, true] {
        let handler = ObserverHandler::new();
        let (mut client, task) = pair(&handler, false);
        let hello = hello(&mut client);
        let _ = send(&mut client, &request(&hello, "status", 1, 1));
        write_json_line(
            &mut client,
            &request(
                &hello,
                "status",
                if duplicate_id { 1 } else { 2 },
                if duplicate_id { 2 } else { 1 },
            ),
        )
        .unwrap();
        assert!(read_frame(&mut client).is_err());
        drop(client);
        assert!(task.join().unwrap().is_err());
        assert_eq!(handler.reads.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn d2_observer_invalidates_identity_and_drops_metadata_racing_change() {
    for during_read in [false, true] {
        let handler = ObserverHandler::new();
        let (mut client, task) = pair(&handler, false);
        let hello = hello(&mut client);
        if during_read {
            handler.invalidate_on_read.store(true, Ordering::SeqCst);
        } else {
            handler.set(2, SeatAvailability::Available);
        }
        let response = send(&mut client, &request(&hello, "get_users", 1, 1));
        assert_eq!(response["result"]["type"], "unavailable");
        assert_eq!(response["availability"], "unknown_identity");
        drop(client);
        assert!(task.join().unwrap().is_err());
        assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn d2_observer_backend_failure_is_unknown_not_available() {
    let handler = ObserverHandler::new();
    let (mut client, task) = pair(&handler, false);
    let hello = hello(&mut client);
    handler.set(0, SeatAvailability::UnknownBackendUnavailable);
    let response = send(&mut client, &request(&hello, "status", 1, 1));
    assert_eq!(response["result"]["type"], "unavailable");
    assert_eq!(response["availability"], "unknown_backend_unavailable");
    drop(client);
    assert!(task.join().unwrap().is_err());
    assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
}

#[test]
fn d2_reconnect_rejects_old_binding_and_unknown_cannot_be_promoted() {
    let handler = ObserverHandler::new();
    let (mut first, task) = pair(&handler, false);
    let old = hello(&mut first);
    drop(first);
    assert!(task.join().unwrap().is_ok());
    let (mut second, task) = pair(&handler, false);
    let new = hello(&mut second);
    assert_ne!(old["connection_id"], new["connection_id"]);
    write_json_line(&mut second, &request(&old, "status", 1, 1)).unwrap();
    assert!(read_frame(&mut second).is_err());
    drop(second);
    assert!(task.join().unwrap().is_err());
    handler.set(0, SeatAvailability::UnknownBackendUnavailable);
    let (mut client, task) = pair(&handler, false);
    let hello = hello(&mut client);
    handler.set(1, SeatAvailability::Available);
    let response = send(&mut client, &request(&hello, "get_sessions", 1, 1));
    assert_eq!(response["availability"], "unknown_identity");
    assert_eq!(response["result"]["type"], "unavailable");
    drop(client);
    assert!(task.join().unwrap().is_err());
    assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
    assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
}

#[path = "observation_limit_tests.rs"]
mod limit_tests;
