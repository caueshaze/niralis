//! A read lease excludes pre-existing writers and detects subsequent breaks.
use std::os::fd::AsRawFd;

use crate::DiscoveryError;

// Linux uapi asm-generic/fcntl.h; unsupported architectures fail at compile time.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "riscv64"
))]
const F_SETOWN_EX: libc::c_int = 15;

fn failure() -> DiscoveryError {
    DiscoveryError::SessionSelectionChanged
}

#[repr(C)]
struct Owner {
    kind: libc::c_int,
    pid: libc::pid_t,
}

pub(super) struct ReadLease {
    file: std::fs::File,
    _signal: super::profile_signal::SignalScope,
}

impl ReadLease {
    pub(super) fn acquire(file: std::fs::File) -> Result<Self, DiscoveryError> {
        let signal = super::profile_signal::SignalScope::acquire()?;
        let owner = Owner {
            kind: 0, // F_OWNER_TID
            pid: unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t },
        };
        let fd = file.as_raw_fd();
        if unsafe { libc::fcntl(fd, F_SETOWN_EX, &owner) } < 0
            || unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) } < 0
        {
            return Err(failure());
        }
        Ok(Self {
            file,
            _signal: signal,
        })
    }

    pub(super) fn intact(&self) -> bool {
        unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETLEASE) == libc::F_RDLCK }
    }

    pub(super) fn file(&self) -> &std::fs::File {
        &self.file
    }
}

impl Drop for ReadLease {
    fn drop(&mut self) {
        unsafe {
            libc::fcntl(self.file.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn rejects_existing_writer_and_detects_break() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        std::fs::write(&path, b"content").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(ReadLease::acquire(file.try_clone().unwrap()).is_err());
        drop(writer);
        let lease = ReadLease::acquire(file.try_clone().unwrap()).unwrap();
        assert!(lease.intact());
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path);
        assert!(writer.is_err());
        assert!(!lease.intact());
        drop(lease);
    }

    #[test]
    fn rejects_shared_writable_mapping_even_after_writer_fd_closes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        std::fs::write(&path, b"content").unwrap();
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                7,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                writer.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        drop(writer);
        let reader = std::fs::File::open(&path).unwrap();
        let rejected = ReadLease::acquire(reader.try_clone().unwrap()).is_err();
        assert_eq!(unsafe { libc::munmap(mapping, 7) }, 0);
        assert!(rejected);
    }

    #[test]
    fn overlapping_leases_keep_signal_scope_until_both_are_released() {
        let temp = tempfile::tempdir().unwrap();
        let first_path = temp.path().join("first");
        let second_path = temp.path().join("second");
        std::fs::write(&first_path, b"first").unwrap();
        std::fs::write(&second_path, b"second").unwrap();
        let first = ReadLease::acquire(std::fs::File::open(&first_path).unwrap()).unwrap();
        let second = ReadLease::acquire(std::fs::File::open(&second_path).unwrap()).unwrap();
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&first_path)
            .is_err());
        assert!(!first.intact());
        assert!(second.intact());
        drop(first);
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&second_path)
            .is_err());
        assert!(!second.intact());
        drop(second);
    }
}
