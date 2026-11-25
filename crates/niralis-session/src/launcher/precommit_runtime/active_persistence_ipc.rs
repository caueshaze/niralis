use std::io::{self, BufRead, BufReader};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

pub(super) fn poll_fd(
    fd: RawFd,
    events: libc::c_short,
    timeout: Duration,
) -> io::Result<libc::c_short> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(if rc == 0 { 0 } else { pfd.revents });
    }
}

pub(super) fn accept_with_deadline(
    listener: &UnixListener,
    deadline: Instant,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || poll_fd(listener.as_raw_fd(), libc::POLLIN, remaining)? == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "accept timed out"));
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

pub(super) fn send_pre_request_fd(stream: &UnixStream, header: &[u8], fd: RawFd) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: header.as_ptr() as *mut libc::c_void,
        iov_len: header.len(),
    };
    let mut cmsg_buf =
        [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len();
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(&fd as *const RawFd, libc::CMSG_DATA(cmsg).cast(), 1);
    }
    if unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn recv_pre_request_and_fd(
    stream: &UnixStream,
    deadline: Instant,
) -> io::Result<(u32, OwnedFd)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if poll_fd(stream.as_raw_fd(), libc::POLLIN, remaining)? & libc::POLLIN == 0 {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "recvmsg timed out"));
    }
    let mut buf = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf =
        [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len();
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated recvmsg",
        ));
    }
    let mut received_fd: Option<OwnedFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut raw: RawFd = -1;
                std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg).cast(), &mut raw, 1);
                if raw >= 0 {
                    received_fd = Some(OwnedFd::from_raw_fd(raw));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let fd = received_fd.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing fd"))?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0
        || (stat.st_mode & libc::S_IFMT) != libc::S_IFIFO
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a pipe"));
    }
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || (flags & libc::FD_CLOEXEC) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing FD_CLOEXEC",
        ));
    }
    let text = std::str::from_utf8(&buf[..n as usize])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))?;
    let pid: u32 = text
        .trim()
        .strip_prefix("pre-request ")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad header"))?;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    } < 0
        || cred.pid <= 0
        || cred.pid as u32 != pid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SO_PEERCRED mismatch",
        ));
    }
    Ok((pid, fd))
}

pub(super) fn read_pipe_to_eof_with_deadline(
    fd: &OwnedFd,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || poll_fd(fd.as_raw_fd(), libc::POLLIN | libc::POLLHUP, remaining)? == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pipe EOF timed out",
            ));
        }
        let n = unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..n as usize]);
    }
}

pub(super) fn read_line_with_deadline(
    stream: &UnixStream,
    deadline: Instant,
) -> io::Result<String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if poll_fd(stream.as_raw_fd(), libc::POLLIN | libc::POLLHUP, remaining)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "barrier read timed out",
        ));
    }
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    Ok(line)
}

pub(super) fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
    }
}

pub(super) fn wait_pidfd_terminal(pidfd: &OwnedFd, deadline: Instant) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if poll_fd(pidfd.as_raw_fd(), libc::POLLIN, remaining)? & libc::POLLIN == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "pidfd wait timed out",
        ));
    }
    Ok(())
}
