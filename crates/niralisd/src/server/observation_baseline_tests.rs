#[cfg(test)]
#[test]
fn d2_observation_negotiates_without_admission_generation() {
    struct NoAdmission;
    impl RequestHandler for NoAdmission {
        fn seat_generation(&self, _: &niralis_protocol::SeatId) -> Option<u64> { None }
        fn handle(&self, _: NiralisRequest) -> niralis_protocol::NiralisResponse { panic!("no generic dispatch"); }
    }
    let (server, mut client) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    let task = std::thread::spawn(move || handle_client(server, &NoAdmission, &GreeterIdentity { username: "test".into(), uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } }, "seat0"));
    client.write_all(b"{\"protocol_version\":3,\"message_type\":\"observe\"}\n").unwrap();
    let response = read_frame(&mut client);
    drop(client);
    let result = task.join().unwrap();
    assert!(response.is_ok(), "explicit observation handshake must remain available: {result:?}");
    let response: serde_json::Value = serde_json::from_slice(&response.unwrap()).unwrap();
    assert_eq!(response["protocol_version"], 3);
    assert_eq!(response["mode"], "observation_only");
    assert_eq!(response["availability"], "unknown_backend_unavailable");
}
