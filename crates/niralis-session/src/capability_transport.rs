//! Experimental single-use FD transfer over an already authenticated private
//! Unix datagram socket. This is not connected to production profile launches.
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;

const VERSION: u8 = 1;
const FRAME: usize = 33;

/// Domain-separated transaction and profile binding for the v16 private channel.
pub fn worker_binding(request: &crate::WorkerPamSessionRequest) -> io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let profile = request
        .launch_plan
        .trusted_profile
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing profile"))?;
    request
        .launch_plan
        .validate_for_expected_mode(crate::SessionExecPlanMode::TrustedProfile)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mode"))?;
    request
        .launch_plan
        .validate_for_worker_transaction(&request.transaction, request.connection.as_ref())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "transaction"))?;
    let bytes = serde_json::to_vec(&(&request.transaction, &request.connection, profile))
        .map_err(io::Error::other)?;
    let mut hash = Sha256::new();
    hash.update(b"niralis:i1c:worker-capability:v16\0");
    hash.update(bytes);
    Ok(hash.finalize().into())
}

/// A receipt means only that this receiver closed its received FD; it is not
/// proof that the process was reaped or that every copy was discarded.
pub fn send_discard_receipt(socket: &UnixDatagram, binding: &[u8; 32]) -> io::Result<()> {
    let mut frame = [0u8; 34];
    frame[0] = VERSION;
    frame[1] = 1;
    frame[2..].copy_from_slice(binding);
    let n = unsafe {
        libc::send(
            socket.as_raw_fd(),
            frame.as_ptr().cast(),
            frame.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n != frame.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "partial receipt"));
    }
    Ok(())
}

pub fn read_discard_receipt(socket: &UnixDatagram, binding: &[u8; 32]) -> io::Result<()> {
    let mut frame = [0u8; 35];
    let n = socket.recv(&mut frame)?;
    if n != 34 || frame[0] != VERSION || frame[1] != 1 || &frame[2..34] != binding {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid receipt",
        ));
    }
    Ok(())
}

/// Transfer a descriptor with a caller-provided, transaction-scoped binding.
/// The receiver must additionally verify the file and the active authority.
pub fn send<S: AsRawFd>(socket: &S, fd: &OwnedFd, binding: &[u8; 32]) -> io::Result<()> {
    let mut frame = [0u8; FRAME];
    frame[0] = VERSION;
    frame[1..].copy_from_slice(binding);
    let mut iov = libc::iovec {
        iov_base: frame.as_mut_ptr().cast(),
        iov_len: frame.len(),
    };
    // usize alignment satisfies cmsghdr alignment.
    let mut control = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize };
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd.as_raw_fd());
        let n = libc::sendmsg(
            socket.as_raw_fd(),
            &msg,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        );
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != FRAME {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial capability frame",
            ));
        }
    }
    Ok(())
}

/// Receive precisely one descriptor. Every received descriptor is closed on error.
pub fn receive<S: AsRawFd>(socket: &S, expected: &[u8; 32]) -> io::Result<OwnedFd> {
    let mut frame = [0u8; FRAME];
    let mut iov = libc::iovec {
        iov_base: frame.as_mut_ptr().cast(),
        iov_len: frame.len(),
    };
    let mut control = [0usize; 32];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of::<[usize; 32]>();
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptors = Vec::new();
    let mut unexpected = false;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let len = (*cmsg).cmsg_len;
            let base = libc::CMSG_LEN(0) as usize;
            if len < base {
                unexpected = true;
                break;
            }
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let bytes = len - base;
                if !bytes.is_multiple_of(size_of::<libc::c_int>()) {
                    unexpected = true;
                }
                for i in 0..bytes / size_of::<libc::c_int>() {
                    let fd = std::ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg).cast::<libc::c_int>().add(i),
                    );
                    descriptors.push(OwnedFd::from_raw_fd(fd));
                }
            } else {
                unexpected = true;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if n as usize != FRAME
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || unexpected
        || frame[0] != VERSION
        || &frame[1..] != expected
        || descriptors.len() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid capability frame",
        ));
    }
    Ok(descriptors.pop().expect("one descriptor"))
}

#[cfg(test)]
#[path = "capability_transport_fd_receipt_tests.rs"]
mod capability_transport_fd_receipt_tests;
