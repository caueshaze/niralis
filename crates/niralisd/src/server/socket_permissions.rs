use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use super::GreeterIdentity;
use crate::error::{NiralisdError, Result};

pub(super) fn secure_runtime_dir(runtime_dir: &Path, greeter_gid: libc::gid_t) -> Result<()> {
    let path = CString::new(runtime_dir.as_os_str().as_bytes())
        .map_err(|_| NiralisdError::InvalidSocketPath(runtime_dir.to_path_buf()))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::open(path.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: raw is a newly opened directory descriptor owned by this scope.
    let directory = unsafe { OwnedFd::from_raw_fd(raw) };
    let uid = unsafe { libc::geteuid() };
    let gid = if uid == 0 { greeter_gid } else { unsafe { libc::getegid() } };
    if unsafe { libc::fchown(directory.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { libc::fchmod(directory.as_raw_fd(), 0o710) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

pub(super) fn configure_socket<F>(
    socket_fd: RawFd,
    socket_path: &Path,
    greeter: &GreeterIdentity,
    ownership_setter: F,
    path_ownership_setter: impl FnOnce(&Path, libc::uid_t, libc::gid_t) -> io::Result<()>,
) -> Result<()>
where
    F: FnOnce(RawFd, libc::uid_t, libc::gid_t) -> io::Result<()>,
{
    ownership_setter(socket_fd, 0, greeter.gid)?;
    if unsafe { libc::fchmod(socket_fd, 0o660) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let metadata = fs::symlink_metadata(socket_path)?;
    if !metadata.file_type().is_socket() {
        return Err(NiralisdError::InvalidSocketPath(socket_path.to_path_buf()));
    }
    path_ownership_setter(socket_path, 0, greeter.gid)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;
    let metadata = fs::symlink_metadata(socket_path)?;
    let mode = metadata.permissions().mode() & 0o777;
    if metadata.uid() != 0 || metadata.gid() != greeter.gid || mode != 0o660 {
        return Err(NiralisdError::InvalidSocketPath(socket_path.to_path_buf()));
    }
    Ok(())
}

pub(super) fn set_socket_ownership(
    socket_fd: RawFd,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    let result = unsafe { libc::fchown(socket_fd, uid, gid) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub(super) fn set_socket_path_ownership(
    socket_path: &Path,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    let path = CString::new(socket_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
    let result = unsafe { libc::chown(path.as_ptr(), uid, gid) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
