use super::*;
use niralis_protocol::{ObservationRequest, ObservationResult, SeatAvailability};
use niralis_session::SeatObservation;
use std::sync::atomic::AtomicBool;

struct ObserverHandler {
    snapshot: Mutex<SeatObservation>,
    reads: AtomicUsize,
    mutations: AtomicUsize,
    invalidate_on_read: AtomicBool,
}
impl ObserverHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            snapshot: Mutex::new(SeatObservation::fixture(
                "seat0",
                1,
                SeatAvailability::RecoveryBlocked,
            )),
            reads: AtomicUsize::new(0),
            mutations: AtomicUsize::new(0),
            invalidate_on_read: AtomicBool::new(false),
        })
    }
    fn set(&self, epoch: u64, state: SeatAvailability) {
        *self.snapshot.lock().unwrap() = SeatObservation::fixture("seat0", epoch, state);
    }
}
impl RequestHandler for ObserverHandler {
    fn handle(&self, _: NiralisRequest) -> niralis_protocol::NiralisResponse {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        panic!("observation reached admission dispatch")
    }
    fn seat_generation(&self, _: &niralis_protocol::SeatId) -> Option<u64> {
        None
    }
    fn observe_seat(&self, _: &niralis_protocol::SeatId) -> SeatObservation {
        self.snapshot.lock().unwrap().clone()
    }
    fn handle_observation(&self, request: ObservationRequest) -> ObservationResult {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.invalidate_on_read.load(Ordering::SeqCst) {
            self.set(2, SeatAvailability::Available);
        }
        match request {
            ObservationRequest::Status => ObservationResult::Status {
                profiles: niralis_protocol::ProfileAvailability::RecoveryCaptureBlocked,
            },
            ObservationRequest::GetSessions => ObservationResult::Sessions { sessions: vec![] },
            ObservationRequest::GetUsers => ObservationResult::Users { users: vec![] },
        }
    }
    fn prepare_login(
        &self,
        _: &GreeterConnectionAuthority,
        _: u64,
    ) -> std::result::Result<
        Option<niralis_session::AttemptCancelState>,
        niralis_protocol::NiralisResponse,
    > {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        panic!("observation prepared login")
    }
    fn connection_closed(&self, _: &GreeterConnectionAuthority) {
        self.mutations.fetch_add(1, Ordering::SeqCst);
    }
}
fn pair(
    handler: &Arc<ObserverHandler>,
    wrong_peer: bool,
) -> (UnixStream, std::thread::JoinHandle<Result<()>>) {
    let (server, client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let handler = handler.clone();
    let task = std::thread::spawn(move || {
        handle_client(
            server,
            handler.as_ref(),
            &GreeterIdentity {
                username: "test".into(),
                uid: unsafe { libc::getuid() } + u32::from(wrong_peer),
                gid: unsafe { libc::getgid() },
            },
            "seat0",
        )
    });
    (client, task)
}
fn hello(client: &mut UnixStream) -> serde_json::Value {
    client
        .write_all(b"{\"protocol_version\":3,\"message_type\":\"observe\"}\n")
        .unwrap();
    serde_json::from_slice(&read_frame(client).unwrap()).unwrap()
}
fn request(hello: &serde_json::Value, kind: &str, id: u64, sequence: u64) -> serde_json::Value {
    let payload = match kind {
        "login" => {
            serde_json::json!({"type":"login", "username":"test", "session":"0123456789abcdef", "secret":"fixture-secret"})
        }
        "cancel" => serde_json::json!({"type":"cancel", "request_id":77}),
        _ => serde_json::json!({"type":kind}),
    };
    serde_json::json!({"protocol_version":3,"message_type":kind,"connection_id":hello["connection_id"],"connection_epoch":hello["connection_epoch"],"seat":hello["seat"],"request_id":id,"sequence":sequence,"payload_len":serde_json::to_vec(&payload).unwrap().len(),"payload":payload})
}
fn send(client: &mut UnixStream, request: &serde_json::Value) -> serde_json::Value {
    write_json_line(client, request).unwrap();
    serde_json::from_slice(&read_frame(client).unwrap()).unwrap()
}
#[test]
fn d2_observer_reads_under_retention_without_login_or_cleanup_authority() {
    let handler = ObserverHandler::new();
    let (mut client, task) = pair(&handler, false);
    let hello = hello(&mut client);
    assert_eq!(hello["availability"], "recovery_blocked");
    for (index, kind) in ["status", "get_sessions", "get_users"]
        .into_iter()
        .enumerate()
    {
        let response = send(
            &mut client,
            &request(&hello, kind, index as u64 + 1, index as u64 + 1),
        );
        assert_eq!(response["availability"], "recovery_blocked");
        assert_eq!(response["validity"], "snapshot_only");
        assert!(!response.to_string().contains("fixture"));
    }
    drop(client);
    assert!(task.join().unwrap().is_ok());
    assert_eq!(handler.reads.load(Ordering::SeqCst), 3);
    assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
}
#[test]
fn d2_all_mutations_and_pam_are_refused_without_side_effects_even_after_clear() {
    for state in [
        SeatAvailability::RecoveryBlocked,
        SeatAvailability::Available,
    ] {
        for kind in [
            "login",
            "cancel",
            "pam_prompt_response",
            "logout",
            "shutdown",
            "reboot",
            "recovery",
            "retry",
            "discard",
            "release",
            "handshake",
        ] {
            let handler = ObserverHandler::new();
            let (mut client, task) = pair(&handler, false);
            let hello = hello(&mut client);
            handler.set(1, state);
            write_json_line(&mut client, &request(&hello, kind, 1, 1)).unwrap();
            assert!(read_frame(&mut client).is_err());
            drop(client);
            assert!(task.join().unwrap().is_err());
            assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
            assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
        }
    }
}
#[test]
fn d2_observer_rejects_wrong_peer_and_old_admission_handshake() {
    let handler = ObserverHandler::new();
    let (client, task) = pair(&handler, true);
    assert!(matches!(
        task.join().unwrap(),
        Err(NiralisdError::PeerCredentialsRejected)
    ));
    drop(client);
    for (version, mode) in [
        (2, "handshake"),
        (2, "observe"),
        (3, "handshake"),
        (4, "observe"),
    ] {
        let (mut client, task) = pair(&handler, false);
        write_json_line(
            &mut client,
            &serde_json::json!({"protocol_version":version,"message_type":mode}),
        )
        .unwrap();
        assert!(read_frame(&mut client).is_err());
        drop(client);
        assert!(task.join().unwrap().is_err());
    }
    assert_eq!(handler.mutations.load(Ordering::SeqCst), 0);
}

#[path = "observation_binding_tests.rs"]
mod binding_tests;
