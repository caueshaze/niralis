fn handle_observer<H: RequestHandler>(mut stream: UnixStream, handler: &H, peer: crate::connection::ValidatedPeerIdentity, seat: &str) -> Result<()> {
    use niralis_protocol::{ObservationHandshakeResponse, ObservationMode, ObservationRequestEnvelope, ObservationResponseEnvelope, ObservationResult, ObservationValidity, OBSERVATION_PROTOCOL_VERSION};
    let seat = niralis_protocol::SeatId::new_for_wire(seat.to_owned());
    let initial = handler.observe_seat(&seat);
    let (id, epoch) = next_connection_identity()?;
    let connection = crate::observation_connection::ObservationConnection { id, epoch, seat, peer, identity: initial.identity().cloned() };
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    write_json_line(&mut stream, &ObservationHandshakeResponse {
        protocol_version: OBSERVATION_PROTOCOL_VERSION, mode: ObservationMode::ObservationOnly,
        connection_id: connection.id.clone(), connection_epoch: connection.epoch, seat: connection.seat.clone(),
        availability: initial.availability(), validity: ObservationValidity::SnapshotOnly,
    })?;
    let mut sequence = niralis_protocol::MonotonicSequence::default();
    let mut ids = HashSet::new();
    loop {
        let frame = match read_frame(&mut stream) { Ok(frame) => zeroize::Zeroizing::new(frame), Err(NiralisdError::FrameTruncated) => return Ok(()), Err(error) => return Err(error) };
        // This enum cannot decode Login, Cancel, PAM, logout or recovery. No
        // conversation, attempt, login task, cleanup or promotion exists here.
        let request: ObservationRequestEnvelope = serde_json::from_slice(&frame).map_err(|_| NiralisdError::ProtocolRejected("observation operation rejected"))?;
        request.validate_shape().map_err(|_| NiralisdError::ProtocolRejected("invalid observation envelope"))?;
        if !connection.matches(&request, peer_credentials(&stream)?) { return Err(NiralisdError::ConnectionAuthorityRejected); }
        sequence.accept(request.sequence).map_err(|_| NiralisdError::ProtocolRejected("non-monotonic sequence"))?;
        if ids.len() >= 4096 || !ids.insert(request.request_id.0) { return Err(NiralisdError::ProtocolRejected("request limit or duplicate id")); }
        // Revalidate AFTER reading the frame and again after metadata lookup.
        let current = handler.observe_seat(&connection.seat);
        let valid = connection.identity.as_ref().zip(current.identity()).is_some_and(|(old, now)| old == now);
        let result = if valid { handler.handle_observation(request.payload) } else { ObservationResult::Unavailable };
        let after = if valid { handler.observe_seat(&connection.seat) } else { current };
        let still_valid = connection.identity.as_ref().zip(after.identity()).is_some_and(|(old, now)| old == now);
        let mut response = ObservationResponseEnvelope {
            request_id: request.request_id, sequence: request.sequence, connection_epoch: connection.epoch,
            availability: if !still_valid && after.identity().is_some() { niralis_protocol::SeatAvailability::UnknownIdentity } else { after.availability() }, validity: ObservationValidity::SnapshotOnly,
            result: if still_valid { result } else { ObservationResult::Unavailable },
        };
        // Bounded output retains the existing transport limit.
        if serde_json::to_vec(&response)?.len() > MAX_GREETER_FRAME_BYTES { response.result = ObservationResult::Unavailable; }
        write_json_line(&mut stream, &response)?;
        if !still_valid { return Err(NiralisdError::ConnectionAuthorityRejected); }
    }
}
