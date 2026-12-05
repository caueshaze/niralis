use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) fn allow_non_root_test_storage() -> bool {
    cfg!(test)
        || cfg!(feature = "integration-test-control")
        || cfg!(feature = "supervisor-test-fixtures")
}

pub(crate) fn temporary_record_path(directory: &Path, lifecycle_id: &str) -> PathBuf {
    directory.join(format!(".{}.tmp", lifecycle_id))
}

pub(crate) fn open_temporary_record(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
}
