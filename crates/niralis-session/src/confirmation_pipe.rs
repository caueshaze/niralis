//! Byte-only confirmation channel. A receipt never proves capability disposal.
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const MAX_CONFIRMATION: usize = 4096;

/// Separate the writer transfer from the executable transfer on the same stream.
fn binding(transaction: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"niralis:i1c:confirmation-pipe:v1\0");
    hash.update(transaction);
    hash.finalize().into()
}

/// Owns the only local reader. The sending copy of the writer is closed before
/// returning, including on a partial/failed send. No descriptor cloning API.
pub struct ConfirmationReader(File);
impl ConfirmationReader {
    pub fn transfer_writer<S: AsRawFd>(socket: &S, transaction: &[u8; 32]) -> io::Result<Self> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        crate::capability_transport::send(socket, &writer, &binding(transaction))?;
        drop(writer);
        Ok(Self(reader.into()))
    }

    /// Read until EOF, with a caller cancellation/deadline check every 50ms.
    /// EOF authenticates neither successful exec nor disposal.
    pub fn read(mut self, mut check: impl FnMut() -> io::Result<()>) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut buffer = [0; 512];
        loop {
            check()?;
            let mut poll = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut poll, 1, 50) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if result == 0 {
                continue;
            }
            match self.0.read(&mut buffer) {
                Ok(0) => return Ok(bytes),
                Ok(n) if bytes.len() + n <= MAX_CONFIRMATION => {
                    bytes.extend_from_slice(&buffer[..n])
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversize confirmation",
                    ))
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// A received, write-only pipe. Consumed on confirmation; never a socket.
pub struct ConfirmationWriter(File);
impl ConfirmationWriter {
    pub fn receive<S: AsRawFd>(socket: &S, transaction: &[u8; 32]) -> io::Result<Self> {
        let fd = crate::capability_transport::receive(socket, &binding(transaction))?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        let descriptor = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0
            || stat.st_mode & libc::S_IFMT != libc::S_IFIFO
            || flags < 0
            || flags & libc::O_ACCMODE != libc::O_WRONLY
            || flags & libc::O_NONBLOCK == 0
            || descriptor < 0
            || descriptor & libc::FD_CLOEXEC == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid confirmation pipe",
            ));
        }
        Ok(Self(fd.into()))
    }

    pub fn confirm(mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_CONFIRMATION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid confirmation length",
            ));
        }
        // Linux PIPE_BUF is 4096: one nonblocking write is atomic or fails.
        self.0.write_all(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    #[test]
    fn byte_receipt_closes_writer_and_cannot_carry_rights() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let reader = ConfirmationReader::transfer_writer(&sender, &[7; 32]).unwrap();
        let writer = ConfirmationWriter::receive(&receiver, &[7; 32]).unwrap();
        let fd: OwnedFd = tempfile::tempfile().unwrap().into();
        assert_eq!(
            crate::capability_transport::send(&writer.0, &fd, &[0; 32])
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTSOCK)
        );
        writer.confirm(b"bound receipt").unwrap();
        assert_eq!(reader.read(|| Ok(())).unwrap(), b"bound receipt");
    }
    #[test]
    fn refuses_socket_file_and_wrong_binding() {
        for fd in [
            OwnedFd::from(tempfile::tempfile().unwrap()),
            OwnedFd::from(UnixStream::pair().unwrap().0),
        ] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            crate::capability_transport::send(&sender, &fd, &binding(&[7; 32])).unwrap();
            assert!(ConfirmationWriter::receive(&receiver, &[7; 32]).is_err());
        }
        let (sender, receiver) = UnixStream::pair().unwrap();
        let _reader = ConfirmationReader::transfer_writer(&sender, &[7; 32]).unwrap();
        assert!(ConfirmationWriter::receive(&receiver, &[8; 32]).is_err());
    }
    #[test]
    fn cancellation_retains_no_confirmation_authority() {
        let (sender, _receiver) = UnixStream::pair().unwrap();
        let reader = ConfirmationReader::transfer_writer(&sender, &[7; 32]).unwrap();
        assert_eq!(
            reader
                .read(|| Err(io::Error::new(io::ErrorKind::Interrupted, "cancel")))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }
}
