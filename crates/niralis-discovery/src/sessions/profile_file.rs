//! Descriptor-based capture. Root is the trust authority, not an adversary.
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use crate::DiscoveryError;

fn failure() -> DiscoveryError {
    DiscoveryError::SessionSelectionChanged
}

use super::profile_security::{metadata_trusted, same_snapshot};

#[derive(Clone, Copy)]
struct Trust {
    uid: u32,
    gid: u32,
    strict: bool,
}

pub(super) fn capture(
    path: &Path,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
) -> Result<super::profile_identity::CapturedFile, DiscoveryError> {
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 {
        return Err(failure());
    }
    if !executable && !path.starts_with("/etc/niralis/profiles") {
        return Err(failure());
    }
    super::profile_security::initial_uid_mapping()?;
    let root = File::open("/").map_err(|_| failure())?;
    let resolved = if executable {
        super::profile_path::merged_usr_alias(&root, path, 0)?
    } else {
        path.to_owned()
    };
    capture_at_with(
        root,
        &resolved,
        Trust {
            uid: 0,
            gid: 0,
            strict: true,
        },
        max,
        executable,
        deadline,
        || {},
    )
}

fn capture_at_with(
    mut directory: File,
    path: &Path,
    trust: Trust,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
    hook: impl FnOnce(),
) -> Result<super::profile_identity::CapturedFile, DiscoveryError> {
    if !metadata_trusted(
        &directory.metadata().map_err(|_| failure())?,
        trust.uid,
        true,
    ) {
        return Err(failure());
    }
    let operational = trust.strict;
    let mut mount = if operational {
        super::profile_security::acl_no_untrusted_write(&directory)?;
        Some(super::profile_security::mount_id(&directory)?.id)
    } else {
        None
    };
    let mut resolved = std::path::PathBuf::from("/");
    let mut root_anchor = None;
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name),
            _ => return Err(failure()),
        }
        if names.len() > 128 {
            return Err(failure());
        }
    }
    if names.is_empty() {
        return Err(failure());
    }
    for (index, name) in names.iter().enumerate() {
        if std::time::Instant::now() >= deadline {
            return Err(failure());
        }
        resolved.push(name);
        let leaf = index + 1 == names.len();
        let name = CString::new(name.as_bytes()).map_err(|_| failure())?;
        let flags = (if leaf { libc::O_PATH } else { libc::O_RDONLY })
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if leaf { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(failure());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let before = file.metadata().map_err(|_| failure())?;
        if !metadata_trusted(&before, trust.uid, !leaf) {
            return Err(failure());
        }
        if operational && !executable && before.gid() != trust.gid {
            return Err(failure());
        }
        if operational {
            let current = super::profile_security::mount_id(&file)?;
            if leaf && executable && current.noexec {
                return Err(failure());
            }
            if mount != Some(current.id)
                && ![
                    "/usr",
                    "/usr/local",
                    "/etc",
                    "/etc/niralis/profiles",
                    "/opt",
                ]
                .iter()
                .any(|allowed| resolved == Path::new(allowed))
            {
                return Err(failure());
            }
            mount = Some(current.id);
        }
        if !leaf {
            if operational {
                super::profile_security::acl_no_untrusted_write(&file)?;
                if !executable && resolved == Path::new("/etc/niralis/profiles") {
                    root_anchor = Some(file.try_clone().map_err(|_| failure())?);
                }
            }
            directory = file;
            continue;
        }
        if operational && !executable && before.nlink() != 1 {
            return Err(failure());
        }
        if operational && !executable && path.is_absolute() && root_anchor.is_none() {
            return Err(failure());
        }
        if executable && before.mode() & 0o111 == 0 {
            return Err(failure());
        }
        if before.len() > max as u64 {
            return Err(failure());
        }
        // Inspect with O_PATH before opening for reading, so special files are
        // never opened as devices or FIFOs. Reopen the pinned inode through
        // procfs rather than resolving the untrusted name a second time.
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let fd_path = CString::new(fd_path).map_err(|_| failure())?;
        let read_fd = unsafe {
            libc::open(
                fd_path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if read_fd < 0 {
            return Err(failure());
        }
        let file = unsafe { File::from_raw_fd(read_fd) };
        if !same_snapshot(&before, &file.metadata().map_err(|_| failure())?) {
            return Err(failure());
        }
        if operational {
            super::profile_security::acl_no_untrusted_write(&file)?;
        }
        // RootOwned capture requires a kernel lease; fixture paths retain their
        // existing mutation hooks and are never an operational trust authority.
        let mut unleased = Some(file);
        let lease = if operational {
            Some(super::profile_lease::ReadLease::acquire(
                unleased.take().ok_or_else(failure)?,
            )?)
        } else {
            None
        };
        let file = lease
            .as_ref()
            .map(|guard| guard.file())
            .or(unleased.as_ref())
            .ok_or_else(failure)?;
        hook();
        let expected = usize::try_from(before.len()).map_err(|_| failure())?;
        let bytes = super::profile_read::read_bounded(file, expected, deadline, || {
            lease.as_ref().is_none_or(|guard| guard.intact())
        })?;
        let after = file.metadata().map_err(|_| failure())?;
        if bytes.len() > max
            || !same_snapshot(&before, &after)
            || bytes.len() as u64 != after.len()
            || lease.as_ref().is_some_and(|guard| !guard.intact())
        {
            return Err(failure());
        }
        return Ok(super::profile_identity::CapturedFile {
            bytes,
            metadata: after,
            mount_id: mount,
            lease,
            _root_anchor: root_anchor,
        });
    }
    Err(failure())
}

#[cfg(any(test, feature = "test-fixtures"))]
#[path = "profile_file_fixture.rs"]
mod fixture;
#[cfg(test)]
use fixture::capture_at;
#[cfg(test)]
pub(super) use fixture::capture_strict_test;
#[cfg(any(test, feature = "test-fixtures"))]
pub(super) use fixture::{capture_fixture, capture_strict_fixture};

#[cfg(test)]
#[path = "profile_file_tests.rs"]
mod tests;
