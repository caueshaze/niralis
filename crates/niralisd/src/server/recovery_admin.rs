use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use niralis_session::{
    RecoveryAdminEnvelope, RecoveryAdminRequest, RecoveryAdminResponse,
    MAX_RECOVERY_ADMIN_PACKET_BYTES, PROFILE_RECOVERY_PROTOCOL_VERSION,
    RECOVERY_ADMIN_PROTOCOL_VERSION,
};
use tracing::{info, warn};

use crate::error::{NiralisdError, Result};
use crate::handler::RecoveryAdminHandler;

const ADMIN_DIR: &str = "/run/niralis/recovery-admin";
const ADMIN_SOCKET: &str = "/run/niralis/recovery-admin/recovery.sock";

pub(super) fn start<H>(handler: Arc<H>) -> Result<()>
where
    H: RecoveryAdminHandler + 'static,
{
    let listener = bind_admin_socket()?;
    std::thread::Builder::new()
        .name("niralis-recovery-admin".to_owned())
        .spawn(move || serve(listener, handler))
        .map_err(NiralisdError::Io)?;
    info!(
        socket = ADMIN_SOCKET,
        "niralis recovery administration listening"
    );
    Ok(())
}

fn serve<H>(listener: OwnedFd, handler: Arc<H>)
where
    H: RecoveryAdminHandler,
{
    loop {
        let accepted = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if accepted < 0 {
            warn!(error = %io::Error::last_os_error(), "recovery administration accept failed");
            continue;
        }
        // SAFETY: accept4 returned a fresh file descriptor.
        let connection = unsafe { OwnedFd::from_raw_fd(accepted) };
        if let Err(error) = handle_connection(&connection, handler.as_ref()) {
            warn!(%error, "recovery administration request rejected");
        }
    }
}

fn handle_connection<H>(connection: &OwnedFd, handler: &H) -> io::Result<()>
where
    H: RecoveryAdminHandler,
{
    let peer = peer_credentials(connection)?;
    if peer.uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recovery administration requires uid 0",
        ));
    }
    let mut buffer = vec![0_u8; MAX_RECOVERY_ADMIN_PACKET_BYTES];
    let received = unsafe {
        libc::recv(
            connection.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = usize::try_from(received)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative packet length"))?;
    if received == 0 || received > buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid recovery administration packet size",
        ));
    }
    let response = response_for_packet(&buffer[..received], handler);
    let response_version = match serde_json::from_slice::<RecoveryAdminEnvelope<RecoveryAdminRequest>>(
        &buffer[..received],
    ) {
        Ok(envelope)
            if envelope.version == PROFILE_RECOVERY_PROTOCOL_VERSION
                && matches!(envelope.message, RecoveryAdminRequest::QueryProfile { .. }) =>
        {
            PROFILE_RECOVERY_PROTOCOL_VERSION
        }
        _ => RECOVERY_ADMIN_PROTOCOL_VERSION,
    };
    let encoded = serde_json::to_vec(&RecoveryAdminEnvelope {
        version: response_version,
        message: response,
    })
    .map_err(io::Error::other)?;
    if encoded.len() > MAX_RECOVERY_ADMIN_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery administration response is too large",
        ));
    }
    let written = unsafe {
        libc::send(
            connection.as_raw_fd(),
            encoded.as_ptr().cast(),
            encoded.len(),
            0,
        )
    };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(written).ok() != Some(encoded.len()) {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial recovery administration packet",
        ));
    }
    Ok(())
}

fn response_for_packet<H>(bytes: &[u8], handler: &H) -> RecoveryAdminResponse
where
    H: RecoveryAdminHandler,
{
    match serde_json::from_slice::<RecoveryAdminEnvelope<RecoveryAdminRequest>>(bytes) {
        Ok(envelope)
            if (envelope.version == RECOVERY_ADMIN_PROTOCOL_VERSION
                && !matches!(envelope.message, RecoveryAdminRequest::QueryProfile { .. }))
                || (envelope.version == PROFILE_RECOVERY_PROTOCOL_VERSION
                    && matches!(envelope.message, RecoveryAdminRequest::QueryProfile { .. })) =>
        {
            match handler.handle_recovery_admin(envelope.message) {
                Ok(message) => message,
                Err(reason) => RecoveryAdminResponse::Rejected {
                    reason,
                    sequence: None,
                },
            }
        }
        Ok(_) => RecoveryAdminResponse::Rejected {
            reason: "unsupported recovery administration protocol version".to_owned(),
            sequence: None,
        },
        Err(_) => RecoveryAdminResponse::Rejected {
            reason: "invalid recovery administration request".to_owned(),
            sequence: None,
        },
    }
}

include!("recovery_admin_layout.rs");
