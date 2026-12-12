use super::*;

#[test]
fn d2_observation_frame_and_request_count_limits_remain_bounded() {
    let handler = ObserverHandler::new();
    let (mut client, task) = pair(&handler, false);
    let _ = hello(&mut client);
    client
        .write_all(&vec![b'x'; MAX_GREETER_FRAME_BYTES])
        .unwrap();
    assert!(read_frame(&mut client).is_err());
    drop(client);
    assert!(matches!(
        task.join().unwrap(),
        Err(NiralisdError::FrameTooLarge)
    ));
    assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
    let (mut client, task) = pair(&handler, false);
    let hello = super::hello(&mut client);
    for n in 1..=4096 {
        let _ = send(&mut client, &request(&hello, "status", n, n));
    }
    write_json_line(&mut client, &request(&hello, "status", 4097, 4097)).unwrap();
    assert!(read_frame(&mut client).is_err());
    drop(client);
    assert!(task.join().unwrap().is_err());
    assert_eq!(handler.reads.load(Ordering::SeqCst), 4096);
    assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
}

#[test]
fn d2_valid_admission_frames_are_refused_in_observation_mode() {
    use niralis_protocol::{GreeterRequestEnvelope, PamPromptResponseEnvelope};
    for state in [
        SeatAvailability::RecoveryBlocked,
        SeatAvailability::Available,
    ] {
        for kind in ["login", "cancel", "pam_prompt_response"] {
            let handler = ObserverHandler::new();
            let (mut client, task) = pair(&handler, false);
            let hello = super::hello(&mut client);
            handler.set(1, state);
            let mut frame = if kind == "pam_prompt_response" {
                let response = serde_json::json!({"Secret":"fixture-secret"});
                serde_json::json!({"protocol_version":2,"message_type":kind,"connection_id":hello["connection_id"],"connection_epoch":hello["connection_epoch"],"seat":hello["seat"],"request_id":1,"transaction_id":"transaction","conversation_id":"conversation","prompt_id":1,"sequence":1,"style":"prompt_echo_off","payload_len":serde_json::to_vec(&response).unwrap().len(),"response":response})
            } else {
                let mut frame = request(&hello, kind, 1, 1);
                frame["protocol_version"] = serde_json::json!(2);
                frame
            };
            if kind == "pam_prompt_response" {
                serde_json::from_value::<PamPromptResponseEnvelope>(frame.clone())
                    .unwrap()
                    .validate_shape()
                    .unwrap();
            } else {
                serde_json::from_value::<GreeterRequestEnvelope>(frame.clone())
                    .unwrap()
                    .validate_shape()
                    .unwrap();
            }
            // Send a complete legacy frame through an observation connection;
            // even keeping v2 cannot re-enter the admission parser.
            write_json_line(&mut client, &frame).unwrap();
            assert!(read_frame(&mut client).is_err());
            drop(client);
            assert!(task.join().unwrap().is_err());
            assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
            assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
            // Same complete payload, explicitly claiming v3, is still forbidden.
            let (mut client, task) = pair(&handler, false);
            let hello = super::hello(&mut client);
            frame["protocol_version"] = serde_json::json!(3);
            frame["connection_id"] = hello["connection_id"].clone();
            frame["connection_epoch"] = hello["connection_epoch"].clone();
            write_json_line(&mut client, &frame).unwrap();
            assert!(read_frame(&mut client).is_err());
            drop(client);
            assert!(task.join().unwrap().is_err());
            assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
            assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
        }
    }
}
