use super::*;

#[test]
fn child_core_writes_ready_from_observed_applied_credentials() {
    let dropper = StubDropper {
        result: Ok(AppliedCredentials {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        }),
        calls: AtomicUsize::new(0),
        target: Mutex::new(None),
    };
    let expectation = sealed_expectation(runtime());
    let mut output = Vec::new();
    let code = super::super::run_child_process_with_dropper(
        Cursor::new(request(1000)),
        &mut output,
        &dropper,
        42,
    );
    assert_eq!(code, 0);
    assert_eq!(dropper.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dropper.target.lock().unwrap().as_ref().unwrap().uid, 1000);
    let response: SessionChildEnvelope<SessionChildResponse> =
        serde_json::from_slice(&output[..output.len() - 1]).expect("response should parse");
    let report = super::super::validate_ready_response(response.message, &expectation, 42, false)
        .expect("ready response from child core must satisfy strict validation");
    assert_eq!(report.applied_credentials.uid, 1000);
    assert_eq!(report.applied_credentials.supplementary_gids, vec![10, 20]);
    assert_eq!(report.runtime_environment.home, expectation.runtime.home);
    assert_eq!(report.runtime_environment.user, "canonical-user");
    assert_eq!(report.runtime_environment.logname, "canonical-user");
    assert_eq!(report.runtime_environment.session_desktop, "niri");
    assert_eq!(report.runtime_environment.seat, "seat0");
    assert_eq!(report.runtime_environment.vtnr, 1);
    assert!(report
        .runtime_environment
        .forbidden_variables_present
        .is_empty());
}

#[test]
fn prepare_writer_sends_only_prepare_and_reports_write_failure() {
    let mut bytes = Vec::new();
    super::super::write_prepare_capability(&mut bytes).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    let decoded: SessionChildEnvelope<SessionChildCommit> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.version, SESSION_CHILD_PROTOCOL_VERSION);
    assert_eq!(decoded.message, SessionChildCommit::PrepareCapability);
    struct Failed;
    impl std::io::Write for Failed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> { Err(std::io::ErrorKind::BrokenPipe.into()) }
        fn flush(&mut self) -> std::io::Result<()> { Err(std::io::ErrorKind::BrokenPipe.into()) }
    }
    assert!(super::super::write_prepare_capability(&mut Failed).is_err());
}

#[test]
fn prepare_reaches_a_separate_process_over_the_child_pipe() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    super::super::write_prepare_capability(&mut input).unwrap();
    drop(input);
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let message: SessionChildEnvelope<SessionChildCommit> = serde_json::from_str(&line).unwrap();
    assert_eq!(message.version, SESSION_CHILD_PROTOCOL_VERSION);
    assert_eq!(message.message, SessionChildCommit::PrepareCapability);
    assert!(child.wait().unwrap().success());
}
