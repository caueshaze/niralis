fn send_recovery_request_on_socket(
    socket: &OwnedFd,
    request: &RecoveryAdminRequest,
) -> Result<RecoveryAdminResponse, CliError> {
    let version = if matches!(request, RecoveryAdminRequest::QueryProfile { .. }) { PROFILE_RECOVERY_PROTOCOL_VERSION } else { RECOVERY_ADMIN_PROTOCOL_VERSION };
    let request = serde_json::to_vec(&RecoveryAdminEnvelope {
        version,
        message: request,
    })?;
    if request.len() > MAX_RECOVERY_ADMIN_PACKET_BYTES {
        return Err(CliError::RecoveryProtocol("request too large".to_owned()));
    }
    if unsafe {
        libc::send(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut buffer = vec![0_u8; MAX_RECOVERY_ADMIN_PACKET_BYTES];
    let received = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
        )
    };
    if received <= 0 || received as usize > buffer.len() {
        return Err(CliError::RecoveryProtocol(
            "invalid response packet".to_owned(),
        ));
    }
    let envelope: RecoveryAdminEnvelope<RecoveryAdminResponse> =
        serde_json::from_slice(&buffer[..received as usize])?;
    if envelope.version != version {
        return Err(CliError::RecoveryProtocol(
            "unsupported response version".to_owned(),
        ));
    }
    Ok(envelope.message)
}
