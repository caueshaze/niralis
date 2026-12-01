//! Resolve only the two conventional merged-/usr aliases, anchored at root.
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::DiscoveryError;

fn failure() -> DiscoveryError {
    DiscoveryError::SessionSelectionChanged
}

pub(super) fn merged_usr_alias(
    root: &File,
    path: &Path,
    uid: u32,
) -> Result<PathBuf, DiscoveryError> {
    let (alias, target) = if path.starts_with("/bin") {
        ("bin", "usr/bin")
    } else if path.starts_with("/sbin") {
        ("sbin", "usr/sbin")
    } else {
        return Ok(path.to_owned());
    };
    let root_meta = root.metadata().map_err(|_| failure())?;
    if !super::profile_security::metadata_trusted(&root_meta, uid, true) {
        return Err(failure());
    }
    super::profile_security::acl_no_untrusted_write(root)?;
    let root_mount = super::profile_security::mount_id(root)?.id;
    let alias_name = CString::new(alias).map_err(|_| failure())?;
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            alias_name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(failure());
    }
    let alias_fd = unsafe { File::from_raw_fd(fd) };
    let metadata = alias_fd.metadata().map_err(|_| failure())?;
    if metadata.is_dir() {
        return Ok(path.to_owned());
    }
    if !metadata.file_type().is_symlink()
        || metadata.uid() != uid
        || super::profile_security::mount_id(&alias_fd)?.id != root_mount
    {
        return Err(failure());
    }
    let mut value = [0u8; 64];
    let n = unsafe { libc::readlinkat(fd, c"".as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if n < 0 || n as usize == value.len() {
        return Err(failure());
    }
    let value = &value[..n as usize];
    if value != target.as_bytes()
        && !(value.first() == Some(&b'/') && &value[1..] == target.as_bytes())
    {
        return Err(failure());
    }
    let remainder = path
        .strip_prefix(Path::new("/").join(alias))
        .map_err(|_| failure())?;
    if remainder.as_os_str().as_bytes().is_empty() {
        return Err(failure());
    }
    Ok(Path::new("/").join(target).join(remainder))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn only_allows_verified_conventional_merged_usr_alias() {
        let root = tempfile::tempdir().unwrap();
        let fd = File::open(root.path()).unwrap();
        let uid = unsafe { libc::geteuid() };
        symlink("usr/bin", root.path().join("bin")).unwrap();
        assert_eq!(
            merged_usr_alias(&fd, Path::new("/bin/tool"), uid).unwrap(),
            Path::new("/usr/bin/tool")
        );
        std::fs::remove_file(root.path().join("bin")).unwrap();
        symlink("../tmp", root.path().join("bin")).unwrap();
        assert!(merged_usr_alias(&fd, Path::new("/bin/tool"), uid).is_err());
        assert!(merged_usr_alias(&fd, Path::new("/bin/tool"), uid.wrapping_add(1)).is_err());
    }
}
