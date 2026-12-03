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
                if bytes % size_of::<libc::c_int>() != 0 {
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
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;

    #[test]
    fn passes_actual_fd_and_sets_cloexec() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(b"bound object").unwrap();
        let fd: OwnedFd = f.into();
        send(&a, &fd, &[7; 32]).unwrap();
        drop(fd);
        let received = receive(&b, &[7; 32]).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut file = unsafe { std::fs::File::from_raw_fd(received.into_raw_fd()) };
        use std::io::Seek;
        file.rewind().unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "bound object");
    }

    #[test]
    fn rejects_wrong_binding_and_missing_descriptor() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        send(&a, &fd, &[1; 32]).unwrap();
        assert!(receive(&b, &[2; 32]).is_err());
        let mut frame = [0u8; FRAME];
        frame[0] = VERSION;
        a.send(&frame).unwrap();
        assert!(receive(&b, &[0; 32]).is_err());
    }

    #[test]
    fn rejects_duplicate_rights_without_leaking() {
        use std::os::unix::fs::MetadataExt;
        let (a, b) = UnixDatagram::pair().unwrap();
        let file = tempfile::tempfile().unwrap();
        let identity = file.metadata().unwrap();
        let count = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter(|entry| {
                    std::fs::metadata(entry.path())
                        .is_ok_and(|m| m.dev() == identity.dev() && m.ino() == identity.ino())
                })
                .count()
        };
        let before = count();
        let mut frame = [0u8; FRAME];
        frame[0] = VERSION;
        let mut iov = libc::iovec {
            iov_base: frame.as_mut_ptr().cast(),
            iov_len: frame.len(),
        };
        let mut control = [0usize; 8];
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen =
            unsafe { libc::CMSG_SPACE((2 * size_of::<libc::c_int>()) as u32) as usize };
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN((2 * size_of::<libc::c_int>()) as u32) as usize;
            let ptr = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
            std::ptr::write_unaligned(ptr, file.as_raw_fd());
            std::ptr::write_unaligned(ptr.add(1), file.as_raw_fd());
            assert_eq!(
                libc::sendmsg(a.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                FRAME as isize
            );
        }
        assert!(receive(&b, &[0; 32]).is_err());
        assert_eq!(count(), before);
    }
    /// A sender close is not a receiver cleanup acknowledgement.
    #[test]
    fn queued_capability_survives_sender_and_original_fd_close() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        send(&sender, &fd, &[9; 32]).unwrap();
        drop(fd);
        drop(sender);
        let received = receive(&receiver, &[9; 32]).unwrap();
        assert!(unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } >= 0);
    }
    #[test]
    fn receipt_is_versioned_bound_and_rejects_other_attempt() {
        let (a, b) = UnixDatagram::pair().unwrap();
        send_discard_receipt(&a, &[3; 32]).unwrap();
        read_discard_receipt(&b, &[3; 32]).unwrap();
        send_discard_receipt(&a, &[4; 32]).unwrap();
        assert!(read_discard_receipt(&b, &[3; 32]).is_err());
        let mut bad = [0u8; 34];
        bad[0] = VERSION + 1;
        bad[1] = 1;
        bad[2..].copy_from_slice(&[3; 32]);
        a.send(&bad).unwrap();
        assert!(read_discard_receipt(&b, &[3; 32]).is_err());
    }
}
