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

impl VerifiedExecutable {
    /// Reject unsupported formats and files without a SHA-256 verity measurement.
    pub fn measure(file: File) -> io::Result<Self> {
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
