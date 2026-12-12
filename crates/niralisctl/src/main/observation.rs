#[derive(Debug, Subcommand)]
enum ObservationCommand { Status, Users, Sessions }

fn run_observation(socket: &std::path::Path, command: ObservationCommand) -> Result<(), CliError> {
    let request = match command {
        ObservationCommand::Status => niralis_protocol::ObservationRequest::Status,
        ObservationCommand::Users => niralis_protocol::ObservationRequest::GetUsers,
        ObservationCommand::Sessions => niralis_protocol::ObservationRequest::GetSessions,
    };
    let response = send_observation_request(socket, request)?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

fn send_observation_request(socket: &std::path::Path, payload: niralis_protocol::ObservationRequest) -> Result<niralis_protocol::ObservationResponseEnvelope, CliError> {
    use niralis_protocol::{ObservationHandshakeResponse, ObservationMode, ObservationRequestEnvelope, ObservationResponseEnvelope, OBSERVATION_PROTOCOL_VERSION};
    let stream = UnixStream::connect(socket)?;
    let mut reader = BufReader::new(stream);
    serde_json::to_writer(reader.get_mut(), &GreeterHandshake { protocol_version: OBSERVATION_PROTOCOL_VERSION, message_type: "observe".into() })?;
    reader.get_mut().write_all(b"\n")?;
    reader.get_mut().flush()?;
    let mut line = String::new();
    read_observation_line(&mut reader, &mut line)?;
    let hello: ObservationHandshakeResponse = serde_json::from_str(&line)?;
    if hello.protocol_version != OBSERVATION_PROTOCOL_VERSION || hello.mode != ObservationMode::ObservationOnly || hello.connection_epoch == 0 || hello.connection_id.as_str().is_empty() || hello.seat.as_str().is_empty() {
        return Err(CliError::GreeterProtocol("observation negotiation rejected".into()));
    }
    let request = ObservationRequestEnvelope {
        protocol_version: OBSERVATION_PROTOCOL_VERSION, message_type: payload.message_type().into(), connection_id: hello.connection_id, connection_epoch: hello.connection_epoch,
        request_id: RequestId(1), sequence: 1, seat: hello.seat, payload_len: serde_json::to_vec(&payload)?.len(), payload,
    };
    serde_json::to_writer(reader.get_mut(), &request)?;
    reader.get_mut().write_all(b"\n")?;
    reader.get_mut().flush()?;
    line.clear();
    read_observation_line(&mut reader, &mut line)?;
    let response: ObservationResponseEnvelope = serde_json::from_str(&line)?;
    if response.request_id.0 != 1 || response.sequence != 1 || response.connection_epoch != request.connection_epoch {
        return Err(CliError::GreeterProtocol("observation response binding rejected".into()));
    }
    Ok(response)
}

fn read_observation_line(reader: &mut BufReader<UnixStream>, line: &mut String) -> Result<(), CliError> {
    use std::io::Read;
    let bytes = reader.take((MAX_GREETER_FRAME_BYTES + 1) as u64).read_line(line)?;
    if bytes == 0 || bytes > MAX_GREETER_FRAME_BYTES || !line.ends_with('\n') { return Err(CliError::GreeterProtocol("invalid observation frame".into())); }
    Ok(())
}

#[cfg(test)]
#[path = "observation_client_tests.rs"]
mod observation_client_tests;
