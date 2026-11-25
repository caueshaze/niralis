use std::io;

/// Restricted journal diagnostics; public errors remain stable and opaque.
pub(crate) fn log_open_failure(
    storage: &'static str,
    operation: &'static str,
    component: &'static str,
    error: &io::Error,
) {
    tracing::error!(
        storage,
        operation,
        component,
        failure = classify_open_failure(error),
        reason = %error,
        errno = ?error.raw_os_error(),
        "protected storage operation failed"
    );
}

fn classify_open_failure(error: &io::Error) -> &'static str {
    if error.raw_os_error().is_some() {
        "syscall"
    } else if error.kind() == io::ErrorKind::PermissionDenied
        || error.kind() == io::ErrorKind::InvalidData
    {
        "metadata-or-validation"
    } else {
        "operation"
    }
}

#[cfg(test)]
mod tests {
    use super::classify_open_failure;
    use std::io;

    #[test]
    fn diagnostics_separate_syscalls_from_metadata_rejections() {
        let syscall = io::Error::from_raw_os_error(libc::EACCES);
        let metadata = io::Error::new(io::ErrorKind::PermissionDenied, "rejected metadata");
        assert_eq!(classify_open_failure(&syscall), "syscall");
        assert_eq!(classify_open_failure(&metadata), "metadata-or-validation");
        assert_eq!(syscall.raw_os_error(), Some(libc::EACCES));
        assert_eq!(metadata.raw_os_error(), None);
    }
}
