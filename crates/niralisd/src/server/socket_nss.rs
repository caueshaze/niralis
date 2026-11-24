use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use niralis_protocol::{
    GreeterHandshake, GreeterHandshakeResponse, GreeterRequest,
    GreeterRequestEnvelope, GreeterResponseEnvelope, NiralisRequest,
    GREETER_PROTOCOL_VERSION, MAX_GREETER_FRAME_BYTES,
};
use tracing::{info, warn};
use crate::config::Config;
use crate::connection::GreeterConnectionAuthority;
use crate::error::{NiralisdError, Result};
use crate::handler::{RecoveryAdminHandler, RequestHandler};
mod socket_permissions;
const NSS_BUFFER_FALLBACK: usize = 1024;
const NSS_BUFFER_MAX: usize = 1024 * 1024;
const MAX_GREETER_CONNECTIONS: usize = 32;
static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
#[derive(Debug, Clone, PartialEq, Eq)]
struct GreeterIdentity {
    username: String,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

enum NssLookupResult {
    Found(GreeterIdentity),
    NotFound,
    Retry,
    Error(io::Error),
}

pub fn run<H>(config: &Config, handler: H) -> Result<()>
where
    H: RequestHandler + RecoveryAdminHandler + 'static,
{
    let greeter = resolve_greeter_identity(&config.greeter.user)?;
    let handler = Arc::new(handler);

    recovery_admin::start(Arc::clone(&handler))?;

    let mut endpoints = Vec::new();
    if !config.daemon.seat.is_empty() {
        endpoints.push((config.daemon.socket.clone(), config.daemon.seat.clone()));
    }
    endpoints.extend(config.daemon.seats.iter().map(|entry| (entry.socket.clone(), entry.seat.clone())));
    if endpoints.is_empty()
        || endpoints.iter().any(|(_, seat)| seat.is_empty())
        || endpoints.iter().enumerate().any(|(index, (socket, seat))| endpoints[..index].iter().any(|(other_socket, other_seat)| socket == other_socket || seat == other_seat))
    {
        return Err(NiralisdError::InvalidSeatConfiguration("seats must have unique non-empty socket and seat"));
    }
    let listeners = endpoints
        .into_iter()
        .map(|(socket, seat)| bind_socket(&socket, &greeter).map(|listener| (listener, socket, seat)))
        .collect::<Result<Vec<_>>>()?;
    // Keep one listener on the calling thread.  `run` is the daemon's main
    // lifecycle boundary: spawning every listener and returning would make a
    // successfully-started daemon immediately exit under systemd, which also
    // tears down its public sockets.
    let mut listeners = listeners.into_iter();
    let (primary_listener, primary_socket, primary_seat) = listeners
        .next()
        .expect("validated non-empty endpoint list must bind at least one listener");
    for (listener, socket, seat) in listeners {
        let handler = Arc::clone(&handler);
        let greeter = greeter.clone();
        thread::spawn(move || serve_listener(listener, socket, seat, handler, greeter));
    }
    serve_listener(primary_listener, primary_socket, primary_seat, handler, greeter);
    Ok(())
}

fn serve_listener<H>(listener: UnixListener, socket: std::path::PathBuf, seat: String, handler: Arc<H>, greeter: GreeterIdentity)
where
    H: RequestHandler + RecoveryAdminHandler + 'static,
{
    info!(socket = %socket.display(), %seat, "niralisd listening");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if ACTIVE_CONNECTIONS.fetch_add(1, Ordering::AcqRel) >= MAX_GREETER_CONNECTIONS {
                    ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
                    warn!("greeter connection limit reached");
                    continue;
                }
                let handler = Arc::clone(&handler);
                let expected_peer = greeter.clone();
                let seat = seat.clone();
                std::thread::spawn(move || {
                    let result = handle_client(stream, handler.as_ref(), &expected_peer, &seat);
                    ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
                    if let Err(error) = result {
                        warn!(%error, "failed to handle ipc client");
                    }
                });
            }
            Err(error) => warn!(%error, "failed to accept ipc client"),
        }
    }

}

fn bind_socket(socket_path: &Path, greeter: &GreeterIdentity) -> Result<UnixListener> {
    bind_socket_with(
        socket_path,
        greeter,
        socket_permissions::set_socket_ownership,
        socket_permissions::set_socket_path_ownership,
    )
}

fn bind_socket_with<F, G>(
    socket_path: &Path,
    greeter: &GreeterIdentity,
    ownership_setter: F,
    path_ownership_setter: G,
) -> Result<UnixListener>
where
    F: FnOnce(RawFd, libc::uid_t, libc::gid_t) -> io::Result<()>,
    G: FnOnce(&Path, libc::uid_t, libc::gid_t) -> io::Result<()>,
{
    let runtime_dir = socket_path
        .parent()
        .ok_or_else(|| NiralisdError::InvalidSocketPath(socket_path.to_path_buf()))?;

    if runtime_dir.exists() {
        let metadata = fs::symlink_metadata(runtime_dir)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(NiralisdError::InvalidSocketPath(runtime_dir.to_path_buf()));
        }
    } else {
        fs::create_dir_all(runtime_dir)?;
    }
    socket_permissions::secure_runtime_dir(runtime_dir, greeter.gid)?;

    if let Ok(metadata) = fs::symlink_metadata(socket_path) {
        if metadata.file_type().is_symlink() {
            return Err(NiralisdError::InvalidSocketPath(socket_path.to_path_buf()));
        }
        if metadata.file_type().is_socket() {
            fs::remove_file(socket_path)?;
        } else {
            return Err(NiralisdError::InvalidSocketPath(socket_path.to_path_buf()));
        }
    }

    let listener = UnixListener::bind(socket_path)?;
    if let Err(error) = socket_permissions::configure_socket(
        listener.as_raw_fd(),
        socket_path,
        greeter,
        ownership_setter,
        path_ownership_setter,
    ) {
        drop(listener);
        let _ = fs::remove_file(socket_path);
        return Err(error);
    }

    Ok(listener)
}

fn resolve_greeter_identity(username: &str) -> Result<GreeterIdentity> {
    resolve_greeter_identity_with(username, lookup_passwd)
}

fn resolve_greeter_identity_with<F>(username: &str, mut lookup: F) -> Result<GreeterIdentity>
where
    F: FnMut(&CStr, &mut [libc::c_char]) -> NssLookupResult,
{
    let username_c =
        CString::new(username).map_err(|_| NiralisdError::GreeterUserNameContainsNul)?;
    let mut buffer = vec![0; nss_initial_buffer_size()];

    loop {
        match lookup(&username_c, &mut buffer) {
            NssLookupResult::Found(identity) => return validate_greeter_identity(identity),
            NssLookupResult::NotFound => {
                return Err(NiralisdError::GreeterUserNotFound(username.to_owned()));
            }
            NssLookupResult::Error(source) => {
                return Err(NiralisdError::GreeterIdentityLookupFailed {
                    username: username.to_owned(),
                    source,
                });
            }
            NssLookupResult::Retry => {
                let next_size = buffer
                    .len()
                    .checked_mul(2)
                    .filter(|size| *size <= NSS_BUFFER_MAX)
                    .ok_or_else(|| NiralisdError::GreeterIdentityLookupFailed {
                        username: username.to_owned(),
                        source: io::Error::from_raw_os_error(libc::ERANGE),
                    })?;
                buffer.resize(next_size, 0);
            }
        }
    }
}
fn validate_greeter_identity(identity: GreeterIdentity) -> Result<GreeterIdentity> {
    if identity.uid == 0 {
        return Err(NiralisdError::InvalidGreeterUid);
    }
    if identity.gid == 0 {
        return Err(NiralisdError::InvalidGreeterGid);
    }
    Ok(identity)
}
fn nss_initial_buffer_size() -> usize {
    // SAFETY: `sysconf` has no Rust-visible memory safety preconditions.
    let configured_size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if configured_size > 0 {
        usize::try_from(configured_size)
            .ok()
            .filter(|size| *size <= NSS_BUFFER_MAX)
            .unwrap_or(NSS_BUFFER_FALLBACK)
    } else {
        NSS_BUFFER_FALLBACK
    }
}
