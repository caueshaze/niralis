use super::bootstrap::Bootstrap;
use crate::confirmation_pipe::ConfirmationReader;
use niralis_discovery::sessions::OwnerRecaptureRequest;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    binding: [u8; 32],
    capture: OwnerRecaptureRequest,
}

#[derive(Serialize)]
struct Ready<'a> {
    version: u32,
    owner_pid: u32,
    address: &'a str,
    binding: [u8; 32],
    verity_measure: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRequest {
    version: u32,
    binding: [u8; 32],
    probe_pid: u32,
    probe_uid: u32,
}

fn read_request<T: serde::de::DeserializeOwned>(
    deadline: Instant,
    bootstrap: &mut Bootstrap,
) -> io::Result<T> {
    let mut bytes = Vec::new();
    loop {
        bootstrap.policy.check()?;
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner bootstrap deadline",
            ));
        }
        let mut poll = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, 50) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result == 0 {
            continue;
        }
        let mut byte = 0u8;
        if unsafe { libc::read(0, (&mut byte as *mut u8).cast(), 1) } != 1 {
            return Err(io::Error::other("owner bootstrap EOF"));
        }
        if byte == b'\n' {
            return serde_json::from_slice(&bytes).map_err(io::Error::other);
        }
        if bytes.len() == 16384 {
            return Err(io::Error::other("owner bootstrap too large"));
        }
        bytes.push(byte);
    }
}

pub(super) fn run(mut bootstrap: Bootstrap) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let request: Request = read_request(deadline, &mut bootstrap)?;
    if request.version != 1 || request.binding == [0; 32] {
        return Err(io::Error::other("capture binding"));
    }
    let executable = request
        .capture
        .capture(deadline)
        .map_err(io::Error::other)?;
    transport(bootstrap, request.binding, executable, deadline)
}

pub(super) fn transport(
    mut bootstrap: Bootstrap,
    binding: [u8; 32],
    executable: niralis_discovery::verified_executable::VerifiedExecutable,
    deadline: Instant,
) -> io::Result<()> {
    let measure = *executable.verity_digest();
    let executable: OwnedFd = executable.into_file().into();
    bootstrap.policy.check()?;
    let (listener, name) = create_endpoint()?;
    let ready = Ready {
        version: 1,
        owner_pid: std::process::id(),
        address: &name,
        binding,
        verity_measure: measure,
    };
    serde_json::to_writer(std::io::stdout(), &ready)?;
    std::io::stdout().write_all(b"\n")?;
    std::io::stdout().flush()?;
    let peer_request: PeerRequest = read_request(deadline, &mut bootstrap)?;
    if peer_request.version != 1
        || peer_request.binding != binding
        || peer_request.probe_pid == 0
        || peer_request.probe_pid > i32::MAX as u32
    {
        return Err(io::Error::other("peer authorization binding"));
    }
    let peer = accept(
        listener,
        peer_request.probe_pid,
        peer_request.probe_uid,
        deadline,
        &mut bootstrap,
    )?;
    // listener consumed; no second peer and no endpoint handed to the parent.
    bootstrap.policy.check()?;
    crate::capability_transport::send(&peer, &executable, &binding)?;
    let reader = ConfirmationReader::transfer_writer(&peer, &binding)?;
    let confirmation = reader.read(|| {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "confirmation deadline",
            ));
        }
        bootstrap.policy.check()
    })?;
    let confirmation: Confirmation = serde_json::from_slice(&confirmation)?;
    if confirmation.version != 7
        || confirmation.binding != binding
        || confirmation.probe_pid != peer_request.probe_pid
        || confirmation.verity_measure != measure
    {
        return Err(io::Error::other("owner confirmation mismatch"));
    }
    drop(executable);
    drop(peer);
    bootstrap.policy.check()?;
    // This is only a local closure report, never a disposal witness.
    serde_json::to_writer(std::io::stdout(), &confirmation)?;
    std::io::stdout().write_all(b"\n")?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    version: u32,
    binding: [u8; 32],
    verity_measure: [u8; 32],
    probe_pid: u32,
}

fn accept(
    listener: UnixListener,
    pid: u32,
    uid: u32,
    deadline: Instant,
    bootstrap: &mut Bootstrap,
) -> io::Result<UnixStream> {
    loop {
        bootstrap.policy.check()?;
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "owner rendezvous"));
        }
        let mut poll = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, 50) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result == 0 {
            continue;
        }
        let (stream, _) = listener.accept()?;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of_val(&cred)
            || cred.pid <= 0
            || cred.pid as u32 != pid
            || cred.uid != uid
        {
            return Err(io::Error::other("owner rendezvous peer mismatch"));
        }
        return Ok(stream);
    }
}

fn create_endpoint() -> io::Result<(UnixListener, String)> {
    let mut nonce = [0u8; 32];
    if unsafe { libc::getrandom(nonce.as_mut_ptr().cast(), nonce.len(), 0) } != nonce.len() as isize
    {
        return Err(io::Error::last_os_error());
    }
    let name = format!(
        "niralis-i1c-{}",
        nonce.iter().map(|n| format!("{n:02x}")).collect::<String>()
    );
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let listener = UnixListener::bind_addr(&address)?;
    listener.set_nonblocking(true)?;
    Ok((listener, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_rendezvous_matches_probe_format_and_dies_with_listener() {
        let (listener, name) = create_endpoint().unwrap();
        assert_eq!(name.len(), "niralis-i1c-".len() + 64);
        assert!(name["niralis-i1c-".len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit()));
        let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let peer = UnixStream::connect_addr(&address).unwrap();
        drop(listener);
        assert!(UnixStream::connect_addr(&address).is_err());
        drop(peer);
    }
}
