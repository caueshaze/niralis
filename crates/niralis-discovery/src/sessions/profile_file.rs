//! Descriptor-based capture. Root is the trust authority, not an adversary.
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use crate::DiscoveryError;

fn failure() -> DiscoveryError {
    DiscoveryError::SessionSelectionChanged
}

fn metadata_trusted(metadata: &std::fs::Metadata, uid: u32, directory: bool) -> bool {
    metadata.uid() == uid
        && metadata.mode() & 0o022 == 0
        && if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        }
}

fn same_snapshot(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.size() == b.size()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

pub(super) fn capture(
    path: &Path,
    max: usize,
    executable: bool,
) -> Result<(Vec<u8>, std::fs::Metadata), DiscoveryError> {
    if !path.is_absolute() {
        return Err(failure());
    }
    let root = File::open("/").map_err(|_| failure())?;
    capture_at(root, path, 0, max, executable)
}

fn capture_at(
    directory: File,
    path: &Path,
    trusted_uid: u32,
    max: usize,
    executable: bool,
) -> Result<(Vec<u8>, std::fs::Metadata), DiscoveryError> {
    capture_at_with(directory, path, trusted_uid, max, executable, || {})
}

fn capture_at_with(
    mut directory: File,
    path: &Path,
    trusted_uid: u32,
    max: usize,
    executable: bool,
    hook: impl FnOnce(),
) -> Result<(Vec<u8>, std::fs::Metadata), DiscoveryError> {
    if !metadata_trusted(
        &directory.metadata().map_err(|_| failure())?,
        trusted_uid,
        true,
    ) {
        return Err(failure());
    }
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name),
            _ => return Err(failure()),
        }
    }
    if names.is_empty() {
        return Err(failure());
    }
    for (index, name) in names.iter().enumerate() {
        let leaf = index + 1 == names.len();
        let name = CString::new(name.as_bytes()).map_err(|_| failure())?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if leaf { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(failure());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let before = file.metadata().map_err(|_| failure())?;
        if !metadata_trusted(&before, trusted_uid, !leaf) {
            return Err(failure());
        }
        if !leaf {
            directory = file;
            continue;
        }
        if executable && before.mode() & 0o111 == 0 {
            return Err(failure());
        }
        if before.len() > max as u64 {
            return Err(failure());
        }
        hook();
        let mut bytes = Vec::new();
        (&mut file)
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| failure())?;
        let after = file.metadata().map_err(|_| failure())?;
        if bytes.len() > max || !same_snapshot(&before, &after) || bytes.len() as u64 != after.len()
        {
            return Err(failure());
        }
        return Ok((bytes, after));
    }
    Err(failure())
}

#[cfg(any(test, feature = "test-fixtures"))]
pub(super) fn capture_fixture(
    root: &Path,
    path: &Path,
    max: usize,
    executable: bool,
) -> Result<(Vec<u8>, std::fs::Metadata), DiscoveryError> {
    let relative = path.strip_prefix(root).map_err(|_| failure())?;
    capture_at(
        File::open(root).map_err(|_| failure())?,
        relative,
        unsafe { libc::geteuid() },
        max,
        executable,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn anchored_capture_bounds_and_refuses_symlinks_and_writable_ancestors() {
        let temp = tempfile::tempdir().unwrap();
        let root = || File::open(temp.path()).unwrap();
        let uid = unsafe { libc::geteuid() };
        std::fs::write(temp.path().join("good"), b"hello").unwrap();
        assert_eq!(
            capture_at(root(), Path::new("good"), uid, 5, false)
                .unwrap()
                .0,
            b"hello"
        );
        assert!(capture_at(root(), Path::new("good"), uid, 4, false).is_err());
        std::os::unix::fs::symlink("good", temp.path().join("link")).unwrap();
        assert!(capture_at(root(), Path::new("link"), uid, 5, false).is_err());
        std::fs::create_dir(temp.path().join("writable")).unwrap();
        std::fs::set_permissions(
            temp.path().join("writable"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::write(temp.path().join("writable/file"), b"x").unwrap();
        assert!(capture_at(root(), Path::new("writable/file"), uid, 5, false).is_err());
    }
    #[test]
    fn detects_in_place_mutation_during_capture() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        std::fs::write(&path, b"original").unwrap();
        let directory = File::open(temp.path()).unwrap();
        let result = capture_at_with(
            directory,
            Path::new("file"),
            unsafe { libc::geteuid() },
            100,
            false,
            || {
                std::fs::write(&path, b"replacement").unwrap();
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn rename_during_capture_never_reads_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        let other = temp.path().join("replacement");
        std::fs::write(&path, b"original").unwrap();
        std::fs::write(&other, b"substitute").unwrap();
        let directory = File::open(temp.path()).unwrap();
        let result = capture_at_with(
            directory,
            Path::new("file"),
            unsafe { libc::geteuid() },
            100,
            false,
            || {
                std::fs::rename(&other, &path).unwrap();
            },
        );
        if let Ok((bytes, _)) = result {
            assert_eq!(bytes, b"original");
        }
    }
}
