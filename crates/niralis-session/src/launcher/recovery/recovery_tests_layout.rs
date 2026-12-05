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
        .find("attempt.gate_direct_probe_after_scope")
        .unwrap();
    let ack = source
        .find("WorkerControlRequest::PayloadScopeRegistered")
        .unwrap();
    assert!(persisted < prepare && prepare < gate && gate < ack);
}
