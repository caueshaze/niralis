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
    #[test]
    fn pipe_eof_proves_local_queued_and_received_fixture_references_are_closed() {
        use std::os::fd::FromRawFd;
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) }, 0);
        let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        send(&sender, &writer, &[0x52; 32]).unwrap();
        drop(writer);
        drop(sender);
        let mut byte = 0u8;
        let read = || unsafe { libc::read(reader.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) };
        let mut read = read;
        assert_eq!(read(), -1, "queued SCM_RIGHTS retains writer");
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));
        let remote = receive(&receiver, &[0x52; 32]).unwrap();
        assert_eq!(read(), -1, "received FD retains writer");
        drop(remote);
        drop(receiver);
        assert_eq!(read(), 0, "all fixture writer references closed");
    }

    #[test]
    fn closing_receiver_discards_an_unread_queued_descriptor() {
        use std::os::fd::FromRawFd;
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) }, 0);
        let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        send(&sender, &writer, &[0x53; 32]).unwrap();
        drop(writer);
        drop(sender);
        drop(receiver);
        let mut byte = 0u8;
        assert_eq!(unsafe { libc::read(reader.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) }, 0);
    }

}
