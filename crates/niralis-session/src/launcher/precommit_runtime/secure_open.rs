use super::filesystem::{allow_non_root_test_storage, open_secure_directory};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) fn pin_directory(path: &Path) -> io::Result<(PathBuf, File)> {
    let handle = open_secure_directory(path)?;
    // The procfs magic link names this already-validated open directory, not a
    // component supplied by a caller; retaining the handle pins its inode.
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
    Ok((pinned, handle))
}

pub(crate) fn open_secure_lock(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing lock parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing lock name"))?;
    let (pinned_parent, _parent_handle) = pin_directory(parent)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(pinned_parent.join(name))?;
    let metadata = lock.metadata()?;
    if ((metadata.uid() != 0 || metadata.gid() != 0) && !allow_non_root_test_storage())
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid lock metadata",
        ));
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "lock is held"));
    }
    Ok(lock)
}
