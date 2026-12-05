//! An isolated fs-verity capability primitive; not yet connected to profile launch.
//!
//! A successful measurement is not a trust decision. The caller must bind the
//! measured digest and the separately captured content digest to its authority.
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

const FS_IOC_MEASURE_VERITY: libc::c_ulong = 0xc004_6686;
const FS_VERITY_HASH_ALG_SHA256: u16 = 1;

#[repr(C)]
struct VerityDigest {
    algorithm: u16,
    size: u16,
    digest: [u8; 32],
}

/// Distinguishes a completed failure from an unconfirmed capture worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedCaptureError {
    Rejected,
    Indeterminate,
}

/// Owns a measured ELF descriptor. It cannot be cloned or serialized.
/// This type does not authorize execution or validate filesystem provenance.
pub struct VerifiedExecutable {
    file: File,
    measure: [u8; 32],
}

/// A measured executable paired with the exact catalog selection that
/// authorized its RootOwned recapture. Only discovery can create this token.
/// It is not a transfer authorization and is intentionally not clonable.
pub struct PreparedVerifiedExecutable {
    executable: VerifiedExecutable,
    selection: Box<crate::PreparedSessionLaunch>,
}

impl PreparedVerifiedExecutable {
    pub(crate) fn new(
        executable: VerifiedExecutable,
        selection: crate::PreparedSessionLaunch,
    ) -> Self {
        Self {
            executable,
            selection: Box::new(selection),
        }
    }

    pub fn selection(&self) -> &crate::PreparedSessionLaunch {
        &self.selection
    }

    pub fn into_parts(self) -> (VerifiedExecutable, crate::PreparedSessionLaunch) {
        (self.executable, *self.selection)
    }
}

impl VerifiedExecutable {
    /// Reject unsupported formats and files without a SHA-256 verity measurement.
    pub fn measure(file: File) -> io::Result<Self> {
        // SCM_RIGHTS receivers must retain close-on-exec from the instant the
        // descriptor enters the probe. Never silently repair a missing flag:
        // the preceding window would already be unproved.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::FD_CLOEXEC == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable descriptor lacks CLOEXEC",
            ));
        }
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not an executable regular file",
            ));
        }
        let mut measured = VerityDigest {
            algorithm: 0,
            size: 32,
            digest: [0; 32],
        };
        if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_MEASURE_VERITY, &mut measured) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if measured.algorithm != FS_VERITY_HASH_ALG_SHA256 || measured.size != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported verity digest",
            ));
        }
        let mut header = [0u8; 4];
        if file.read_at(&mut header, 0)? != header.len() || header != *b"\x7fELF" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported executable format",
            ));
        }
        Ok(Self {
            file,
            measure: measured.digest,
        })
    }

    pub fn verity_digest(&self) -> &[u8; 32] {
        &self.measure
    }

    /// Transfer ownership; no pathname lookup is needed by the receiver.
    pub fn into_file(self) -> File {
        self.file
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_non_cloexec_descriptor_before_measurement_and_closes_it() {
        use std::os::fd::{AsRawFd, FromRawFd};
        let file = tempfile::tempfile().unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 32) };
            if raw < 0 {
                unsafe { libc::_exit(1) }
            }
            let duplicated = unsafe { File::from_raw_fd(raw) };
            let rejected = matches!(VerifiedExecutable::measure(duplicated), Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied);
            let closed = unsafe { libc::fcntl(raw, libc::F_GETFD) } == -1;
            unsafe { libc::_exit(if rejected && closed { 0 } else { 1 }) }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn refuses_unprotected_script_and_elf() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"#!/bin/sh\n").unwrap();
        f.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(VerifiedExecutable::measure(f.reopen().unwrap()).is_err());
        f.as_file_mut().set_len(0).unwrap();
        f.as_file_mut().write_all_at(b"\x7fELF", 0).unwrap();
        assert!(VerifiedExecutable::measure(f.reopen().unwrap()).is_err());
    }
}
