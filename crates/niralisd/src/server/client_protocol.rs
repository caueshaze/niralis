use std::collections::HashSet;
use std::sync::Mutex;

fn lookup_passwd(username: &CStr, buffer: &mut [libc::c_char]) -> NssLookupResult {
    // SAFETY: all pointers reference valid writable storage for the duration of
    // this reentrant NSS call. The passwd fields are copied before returning.
    unsafe {
        let mut passwd: libc::passwd = std::mem::zeroed();
        let mut result = std::ptr::null_mut();
        let status = libc::getpwnam_r(username.as_ptr(), &mut passwd, buffer.as_mut_ptr(), buffer.len(), &mut result);
        if status == libc::ERANGE { return NssLookupResult::Retry; }
        if status != 0 { return NssLookupResult::Error(io::Error::from_raw_os_error(status)); }
        if result.is_null() { return NssLookupResult::NotFound; }
        let canonical_name = CStr::from_ptr(passwd.pw_name).to_string_lossy().into_owned();
        NssLookupResult::Found(GreeterIdentity { username: canonical_name, uid: passwd.pw_uid, gid: passwd.pw_gid })
    }
}

fn handle_client<H>(mut stream: UnixStream, handler: &H, expected_peer: &GreeterIdentity, seat: &str) -> Result<()>
where H: RequestHandler {
    let peer = peer_credentials(&stream)?;
    if peer.uid != expected_peer.uid || peer.gid != expected_peer.gid {
        return Err(NiralisdError::PeerCredentialsRejected);
    }
    let handshake: GreeterHandshake = serde_json::from_slice(&read_frame(&mut stream)?)
        .map_err(|_| NiralisdError::ProtocolRejected("invalid handshake"))?;
    if handshake.protocol_version == niralis_protocol::OBSERVATION_PROTOCOL_VERSION && handshake.message_type == "observe" {
        return handle_observer(stream, handler, peer, seat);
    }
    if handshake.protocol_version != GREETER_PROTOCOL_VERSION || handshake.message_type != "handshake" {
        return Err(NiralisdError::ProtocolRejected("invalid handshake"));
    }
    let seat_id = niralis_protocol::SeatId::new_for_wire(seat.to_owned());
    let seat_generation = handler.seat_generation(&seat_id)
        .ok_or(NiralisdError::ConnectionAuthorityRejected)?;
    let authority = next_connection_authority(seat, peer, seat_generation)?;
    // Only this thread reads frames. The login task and PAM transport share a
    // serialized writer, never a cloned reader.
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    let conversation = Arc::new(SocketPamConversation::new(Arc::clone(&writer), authority.connection_id().clone(), authority.connection_epoch(), authority.seat().clone()));
    write_json_line(&mut stream, &GreeterHandshakeResponse {
        protocol_version: GREETER_PROTOCOL_VERSION, connection_id: authority.connection_id().clone(),
        connection_epoch: authority.connection_epoch(), seat: authority.seat().clone(),
    })?;
    std::thread::scope(|scope| {
        let _cleanup = ConnectionCleanup { handler, authority: &authority, conversation: &conversation, stream: &stream.try_clone()? };
        let task_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut login_task: Option<std::thread::ScopedJoinHandle<'_, ()>> = None;
        let mut sequence = niralis_protocol::MonotonicSequence::default();
        let mut request_ids = HashSet::new();
        loop {
            if login_task.is_none() && !handler.greeter_connection_is_current(&authority) {
                return Err(NiralisdError::ConnectionAuthorityRejected);
            }
            let frame = match read_frame(&mut stream) {
                Ok(frame) => frame,
                Err(NiralisdError::FrameTruncated) => break,
                Err(error) => return Err(error),
            };
            #[derive(serde::Deserialize)]
            struct FrameKind<'a> { #[serde(borrow)] message_type: std::borrow::Cow<'a, str> }
            let kind: FrameKind<'_> = serde_json::from_slice(&frame)
                .map_err(|_| NiralisdError::ProtocolRejected("invalid envelope"))?;
            if kind.message_type == "pam_prompt_response" {
                let response = serde_json::from_slice(&frame)
                    .map_err(|_| NiralisdError::ProtocolRejected("invalid PAM response"))?;
                conversation.deliver(response)?;
                continue;
            }
            let envelope: GreeterRequestEnvelope = serde_json::from_slice(&frame)
                .map_err(|_| NiralisdError::ProtocolRejected("invalid envelope"))?;
            envelope.validate_shape().map_err(|_| NiralisdError::ProtocolRejected("invalid envelope"))?;
            if !authority.matches(&envelope.connection_id, envelope.connection_epoch, &envelope.seat) {
                return Err(NiralisdError::ConnectionAuthorityRejected);
            }
            if sequence.accept(envelope.sequence).is_err() {
                return Err(NiralisdError::ProtocolRejected("non-monotonic sequence"));
            }
            let request_id = envelope.request_id;
            if request_ids.len() >= 4096 { return Err(NiralisdError::ProtocolRejected("request limit reached")); }
            if !request_ids.insert(request_id.0) {
                return Err(NiralisdError::ProtocolRejected("duplicate request id"));
            }
            if login_task.as_ref().is_some_and(|task| task.is_finished() || task_done.load(std::sync::atomic::Ordering::Acquire)) {
                let _ = login_task.take().unwrap().join();
            }
            if !matches!(&envelope.payload, GreeterRequest::Cancel { .. }) && login_task.is_none() && !handler.greeter_connection_is_current(&authority) {
                return Err(NiralisdError::ConnectionAuthorityRejected);
            }
            let request = match envelope.payload {
                GreeterRequest::Status => NiralisRequest::Status,
                GreeterRequest::GetUsers => NiralisRequest::GetUsers,
                GreeterRequest::GetSessions => NiralisRequest::GetSessions,
                GreeterRequest::Login { username, session, secret } => {
                    if login_task.is_some() {
                        write_response(&mut *writer.lock().map_err(|_| NiralisdError::ProtocolRejected("writer poisoned"))?, &GreeterResponseEnvelope { request_id, connection_epoch: authority.connection_epoch(), result: niralis_protocol::NiralisResponse::Error { message: "login in progress".to_owned() } })?;
                        continue;
                    }
                    conversation.reset(request_id.0)?;
                    // Register before dispatch so an immediately following Cancel/EOF
                    // cannot outrun ownership of the attempt.
                    match handler.prepare_login(&authority, request_id.0) {
                        Ok(cancel) => {
                            let conversation = Arc::clone(&conversation);
                            let writer = Arc::clone(&writer);
                            task_done.store(false, std::sync::atomic::Ordering::Release);
                            let task_done = Arc::clone(&task_done);
                            let authority = &authority;
                            login_task = Some(scope.spawn(move || {
                                let request = NiralisRequest::Login { username, password: secret.consume().to_string(), session: session.as_str().to_owned() };
                                let result = handler.handle_prepared_login(authority, request_id.0, request, conversation, cancel);
                                task_done.store(true, std::sync::atomic::Ordering::Release);
                                if let Ok(mut writer) = writer.lock() {
                                    if write_response(&mut writer, &GreeterResponseEnvelope { request_id, connection_epoch: authority.connection_epoch(), result }).is_err() {
                                        let _ = writer.shutdown(std::net::Shutdown::Both);
                                    }
                                }
                            }));
                            continue;
                        }
                        Err(result) => {
                            write_response(&mut *writer.lock().map_err(|_| NiralisdError::ProtocolRejected("writer poisoned"))?, &GreeterResponseEnvelope { request_id, connection_epoch: authority.connection_epoch(), result })?;
                            continue;
                        }
                    }
                },
                GreeterRequest::Cancel { request_id: target } => {
                    let result = handler.cancel_authenticated(&authority, request_id.0, target.0);
                    write_response(&mut *writer.lock().map_err(|_| NiralisdError::ProtocolRejected("writer poisoned"))?, &GreeterResponseEnvelope {
                        request_id, connection_epoch: authority.connection_epoch(), result,
                    })?;
                    continue;
                }
            };
            let result = if login_task.is_some() {
                niralis_protocol::NiralisResponse::Error { message: "login in progress".to_owned() }
            } else { handler.handle_authenticated_with_transport(&authority, request_id.0, request, conversation.clone()) };
            write_response(&mut *writer.lock().map_err(|_| NiralisdError::ProtocolRejected("writer poisoned"))?, &GreeterResponseEnvelope {
                request_id, connection_epoch: authority.connection_epoch(), result,
            })?;
        }
        Ok(())
    })
}

include!("socket_pam.rs");

struct ConnectionCleanup<'a, H: RequestHandler> { handler: &'a H, authority: &'a GreeterConnectionAuthority, conversation: &'a SocketPamConversation, stream: &'a UnixStream }

impl<H: RequestHandler> Drop for ConnectionCleanup<'_, H> {
    fn drop(&mut self) {
        // Cleanup runs before scoped login join, including malformed frames.
        self.handler.connection_closed(self.authority);
        niralis_session::PamConversationTransport::cancel(self.conversation);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(4096);
    let mut byte = [0u8; 1];
    loop {
        if frame.len() >= MAX_GREETER_FRAME_BYTES { return Err(NiralisdError::FrameTooLarge); }
        if stream.read(&mut byte)? == 0 { return Err(NiralisdError::FrameTruncated); }
        frame.push(byte[0]);
        if byte[0] == b'\n' { frame.pop(); return Ok(frame); }
    }
}

fn peer_credentials(stream: &UnixStream) -> Result<crate::connection::ValidatedPeerIdentity> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials points to writable storage of the declared size.
    let status = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
        (&mut credentials as *mut libc::ucred).cast(), &mut length) };
    if status != 0 { return Err(NiralisdError::PeerCredentialsUnavailable); }
    Ok(crate::connection::ValidatedPeerIdentity { uid: credentials.uid, gid: credentials.gid, pid: Some(credentials.pid) })
}

fn write_response(writer: &mut UnixStream, response: &GreeterResponseEnvelope) -> Result<()> {
    let encoded = serde_json::to_vec(response)?;
    if encoded.len() > MAX_GREETER_FRAME_BYTES {
        return write_json_line(writer, &GreeterResponseEnvelope {
            request_id: response.request_id, connection_epoch: response.connection_epoch,
            result: niralis_protocol::NiralisResponse::Error { message: "response unavailable".to_owned() },
        });
    }
    writer.write_all(&encoded)?; writer.write_all(b"\n")?; writer.flush()?; Ok(())
}

fn write_json_line<T: serde::Serialize>(writer: &mut UnixStream, value: &T) -> Result<()> {
    let encoded = serde_json::to_vec(value)?;
    if encoded.len() > MAX_GREETER_FRAME_BYTES {
        return Err(NiralisdError::FrameTooLarge);
    }
    writer.write_all(&encoded)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}
