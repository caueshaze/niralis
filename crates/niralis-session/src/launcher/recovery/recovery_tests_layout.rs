#[test]
fn prepare_is_after_persisted_scope_and_before_ack() {
    let source = include_str!("../launch_protocol.rs");
    let persisted = source
        .find("self.supervisor.record_prepared_scope(")
        .unwrap();
    let prepare = source
        .find("WorkerControlRequest::PrepareProbeCapability")
        .unwrap();
    let gate = source
        .find("dispatch_probe_transfer_after_scope")
        .unwrap();
    let p2 = include_str!("../launch_protocol_p2.rs");
    assert!(p2.contains("attempt.gate_direct_probe_after_scope"));
    assert!(p2.contains("transfer_owned_probe_after_scope"));
    let ack = source
        .find("WorkerControlRequest::PayloadScopeRegistered")
        .unwrap();
    assert!(persisted < prepare && prepare < gate && gate < ack);
}
