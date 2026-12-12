use super::*;
use niralis_protocol::{ObservationRequest, ObservationRequestEnvelope, ObservationResult};
use std::os::unix::net::UnixListener;

#[test]
fn d2_cli_observation_negotiates_explicitly_and_checks_response_binding() {
    for wrong_binding in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let task = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            read_observation_line(&mut reader, &mut line).unwrap();
            let hello: GreeterHandshake = serde_json::from_str(&line).unwrap();
            assert_eq!(hello.protocol_version, 3); assert_eq!(hello.message_type, "observe");
            let response = serde_json::json!({"protocol_version":3,"mode":"observation_only","connection_id":"fixture-connection","connection_epoch":12,"seat":"seat0","availability":"recovery_blocked","validity":"snapshot_only"});
            serde_json::to_writer(reader.get_mut(), &response).unwrap(); reader.get_mut().write_all(b"\n").unwrap();
            line.clear(); read_observation_line(&mut reader, &mut line).unwrap();
            let request: ObservationRequestEnvelope = serde_json::from_str(&line).unwrap(); request.validate_shape().unwrap();
            assert_eq!(request.payload, ObservationRequest::Status);
            let response = serde_json::json!({"request_id":1,"sequence":1,"connection_epoch":if wrong_binding { 13 } else { 12 },"availability":"recovery_blocked","validity":"snapshot_only","result":{"type":"status","profiles":"recovery_capture_blocked"}});
            serde_json::to_writer(reader.get_mut(), &response).unwrap(); reader.get_mut().write_all(b"\n").unwrap();
        });
        let result = send_observation_request(&path, ObservationRequest::Status);
        task.join().unwrap();
        if wrong_binding { assert!(result.is_err()); } else { assert!(matches!(result.unwrap().result, ObservationResult::Status { .. })); }
    }
}

#[test]
fn d2_cli_observation_has_no_legacy_downgrade() {
    let root = tempfile::tempdir().unwrap(); let path = root.path().join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let task = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap(); let mut reader = BufReader::new(stream); let mut line = String::new();
        read_observation_line(&mut reader, &mut line).unwrap();
        let legacy = serde_json::json!({"protocol_version":2,"connection_id":"legacy","connection_epoch":12,"seat":"seat0"});
        serde_json::to_writer(reader.get_mut(), &legacy).unwrap(); reader.get_mut().write_all(b"\n").unwrap();
        line.clear(); assert_eq!(reader.read_line(&mut line).unwrap(), 0);
    });
    assert!(send_observation_request(&path, ObservationRequest::GetSessions).is_err());
    task.join().unwrap();
}
