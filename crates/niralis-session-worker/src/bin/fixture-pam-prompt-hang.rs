use niralis_protocol::{
    GreeterConnectionId, PamConversationId, PamMessageStyle, PamPromptEnvelope, PamPromptId,
    RequestId, SeatId, GREETER_PROTOCOL_VERSION,
};
use niralis_session::{
    read_envelope, write_envelope, WorkerEnvelope, WorkerRequest, WorkerResponse,
};
use std::time::Duration;

fn main() {
    let WorkerEnvelope {
        message: WorkerRequest::PamSession(request),
        ..
    } = read_envelope(&mut std::io::stdin().lock()).expect("request")
    else {
        panic!("PAM required")
    };
    let mut preparing = (*request.transaction).clone();
    preparing.stage = "preparing".into();
    write_envelope(
        &mut std::io::stdout().lock(),
        WorkerResponse::Preparing {
            worker_id: request.worker_id.clone(),
            transaction: preparing,
        },
    )
    .expect("preparing");
    let binding = request.connection.expect("binding");
    let message = "Password:".to_owned();
    let prompt = PamPromptEnvelope {
        protocol_version: GREETER_PROTOCOL_VERSION,
        message_type: "pam_prompt".into(),
        connection_id: GreeterConnectionId::new_for_wire(binding.connection_id),
        connection_epoch: binding.connection_epoch,
        seat: SeatId::new_for_wire(binding.seat),
        request_id: RequestId(binding.request_id),
        transaction_id: request.transaction.transaction_id.clone(),
        conversation_id: PamConversationId::new_for_wire(format!(
            "pam-{}",
            request.transaction.lifecycle_id
        )),
        prompt_id: PamPromptId(1),
        sequence: 1,
        style: PamMessageStyle::PromptEchoOff,
        payload_len: message.len(),
        message,
    };
    if let Ok(path) = std::env::var("NIRALIS_TEST_PID_FILE") {
        std::fs::write(path, std::process::id().to_string()).unwrap();
    }
    write_envelope(
        &mut std::io::stdout().lock(),
        WorkerResponse::PamPrompt {
            worker_id: request.worker_id,
            expected_worker_pid: std::process::id(),
            transaction: *request.transaction,
            prompt,
        },
    )
    .expect("prompt");
    // A bounded wait makes reproduction safe even before the fix.
    std::thread::sleep(Duration::from_secs(4));
}
