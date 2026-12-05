use super::*;

#[cfg(any(test, feature = "test-fixtures"))]
pub(in crate::sessions) fn capture_fixture(
    root: &Path,
    path: &Path,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
) -> Result<super::super::profile_identity::CapturedFile, DiscoveryError> {
    let relative = path.strip_prefix(root).map_err(|_| failure())?;
    capture_at_with(
        File::open(root).map_err(|_| failure())?,
        relative,
        Trust {
            uid: unsafe { libc::geteuid() },
            gid: 0,
            strict: false,
        },
        max,
        executable,
        deadline,
        || {},
    )
}

#[cfg(test)]
pub(in crate::sessions) fn capture_at(
    directory: File,
    path: &Path,
    trusted_uid: u32,
    max: usize,
    executable: bool,
) -> Result<super::super::profile_identity::CapturedFile, DiscoveryError> {
    capture_at_with(
        directory,
        path,
        Trust {
            uid: trusted_uid,
            gid: 0,
            strict: false,
        },
        max,
        executable,
        std::time::Instant::now() + super::super::profile_budget::TIME_LIMIT,
        || {},
    )
}

#[cfg(any(test, feature = "test-fixtures"))]
pub(in crate::sessions) fn capture_strict_fixture(
    root: &Path,
    path: &Path,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
) -> Result<super::super::profile_identity::CapturedFile, DiscoveryError> {
    capture_strict_with_hook(root, path, max, executable, deadline, || {})
}

#[cfg(test)]
pub(in crate::sessions) fn capture_strict_test(
    root: &Path,
    path: &Path,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
    hook: impl FnOnce(),
) -> Result<super::super::profile_identity::CapturedFile, DiscoveryError> {
    capture_strict_with_hook(root, path, max, executable, deadline, hook)
}

#[cfg(any(test, feature = "test-fixtures"))]
fn capture_strict_with_hook(
    root: &Path,
    path: &Path,
    max: usize,
    executable: bool,
    deadline: std::time::Instant,
    hook: impl FnOnce(),
) -> Result<super::super::profile_identity::CapturedFile, DiscoveryError> {
    let relative = path.strip_prefix(root).map_err(|_| failure())?;
    capture_at_with(
        File::open(root).map_err(|_| failure())?,
        relative,
        Trust {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            strict: true,
        },
        max,
        executable,
        deadline,
        hook,
    )
}
