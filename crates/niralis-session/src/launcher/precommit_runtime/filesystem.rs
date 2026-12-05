use super::*;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) fn load_records(
    directory: &Path,
) -> io::Result<(BTreeMap<String, PreCommitRuntimeRecord>, bool)> {
    use std::io::Read;
    let mut records = BTreeMap::new();
    let mut quarantined = false;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file()
            || metadata.nlink() != 1
            || metadata.len() > MAX_PRECOMMIT_RECORD_BYTES
            || path.extension().and_then(|ext| ext.to_str()) != Some("json")
            || ((metadata.uid() != 0 || metadata.gid() != 0) && !allow_non_root_test_storage())
            || metadata.permissions().mode() & 0o077 != 0
        {
            quarantined = true;
            continue;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let opened = file.metadata()?;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(io::Error::other("precommit record changed during open"));
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_PRECOMMIT_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let record: PreCommitRuntimeRecord = match serde_json::from_slice(&bytes) {
            Ok(record) if bytes.len() as u64 <= MAX_PRECOMMIT_RECORD_BYTES => record,
            _ => {
                quarantined = true;
                continue;
            }
        };
        if validate_record(&record).is_err()
            || path.file_name().and_then(|name| name.to_str())
                != Some(format!("{}.json", record.lifecycle_id).as_str())
            || records.contains_key(&record.lifecycle_id)
        {
            quarantined = true;
            continue;
        }
        records.insert(record.lifecycle_id.clone(), record);
    }
    Ok((records, quarantined))
}

pub(crate) fn validate_record(record: &PreCommitRuntimeRecord) -> io::Result<()> {
    if !matches!(
        (record.format_version, record.capability_attempt),
        (PRECOMMIT_FORMAT_VERSION, false)
            | (CAPABILITY_PRECOMMIT_FORMAT_VERSION, true)
            | (PROFILE_REQUEST_FORMAT_VERSION, true)
    ) || match (&record.profile_request, record.format_version) {
        (Some(binding), PROFILE_REQUEST_FORMAT_VERSION) => {
            binding.seat != record.seat
                || binding.lifecycle != record.lifecycle_id
                || binding.attempt == 0
                || binding.generation == 0
                || binding.generation.wrapping_add(1) != record.seat_generation
        }
        (None, PRECOMMIT_FORMAT_VERSION | CAPABILITY_PRECOMMIT_FORMAT_VERSION) => false,
        _ => true,
    } || record.transaction_id.is_empty()
        || record.lifecycle_id.is_empty()
        || record.transaction_id != record.lifecycle_id
        || record.admission_attempt_id == 0
        || record.seat.is_empty()
        || record.seat_generation == 0
        || record.boot_id.is_empty()
        || record.worker_pid == Some(0)
        || record.worker_starttime == Some(0)
        || record
            .worker_executable
            .is_some_and(|(_, inode)| inode == 0)
        || (record.stage == "reserved"
            && (record.sequence != 0
                || record.worker_pid.is_some()
                || record.worker_starttime.is_some()
                || record.worker_executable.is_some()))
        || (record.stage == "capture_intent"
            && (!record.capability_attempt
                || record.format_version != PROFILE_REQUEST_FORMAT_VERSION
                || record.profile_request.is_none()
                || record.sequence == 0
                || record.worker_pid.is_some()
                || record.worker_starttime.is_some()
                || record.worker_executable.is_some()))
        || (!matches!(record.stage.as_str(), "reserved" | "capture_intent")
            && (record.worker_pid.is_none()
                || record.worker_starttime.is_none()
                || record.worker_executable.is_none()))
        || (record.handoff_committed != (record.stage == "handoff_started"))
        || !matches!(
            record.stage.as_str(),
            "reserved"
                | "capture_intent"
                | "worker_attached"
                | "authentication_inflight"
                | "authenticated"
                | "preparing_launch"
                | "handoff_started"
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid precommit runtime record",
        ));
    }
    validate_lifecycle_id(&record.lifecycle_id)
}

pub(crate) fn validate_lifecycle_id(value: &str) -> io::Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid precommit lifecycle id",
        ));
    }
    Ok(())
}

pub(crate) fn open_secure_directory(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let root = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let root_meta = root.metadata()?;
    if !root_meta.is_dir()
        || (!allow_non_root_test_storage()
            && (root_meta.uid() != 0 || root_meta.gid() != 0 || root_meta.mode() & 0o022 != 0))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "insecure root directory",
        ));
    }
    let mut dir: OwnedFd = root.into();
    let components = path
        .components()
        .filter(|c| !matches!(c, Component::RootDir))
        .collect::<Vec<_>>();
    if !path.is_absolute() || components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory must be absolute",
        ));
    }
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe path component",
            ));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let final_component = index + 1 == components.len();
        let flags = if final_component {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let mut raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if raw < 0 && io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        }
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let next = unsafe { OwnedFd::from_raw_fd(raw) };
        let stat = File::from(next);
        let metadata = stat.metadata()?;
        if !allow_non_root_test_storage()
            && (!metadata.is_dir()
                || metadata.uid() != 0
                || metadata.gid() != 0
                || metadata.mode() & 0o022 != 0
                || (final_component && metadata.mode() & 0o077 != 0))
            || (allow_non_root_test_storage()
                && (!metadata.is_dir() || (final_component && metadata.mode() & 0o022 != 0)))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "insecure directory component {}",
                    component.as_os_str().to_string_lossy()
                ),
            ));
        }
        dir = stat.into();
    }
    Ok(File::from(dir))
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

pub(crate) fn allow_non_root_test_storage() -> bool {
    cfg!(test)
        || cfg!(feature = "integration-test-control")
        || cfg!(feature = "supervisor-test-fixtures")
}

pub(super) fn temporary_record_path(directory: &Path, lifecycle_id: &str) -> PathBuf {
    directory.join(format!(".{}.tmp", lifecycle_id))
}

pub(super) fn open_temporary_record(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
}
