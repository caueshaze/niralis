use super::*;

pub(crate) fn read_pid_cgroup(pid: u32) -> Result<String, SupervisorRecoveryError> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?;
    let mut unified = text.lines().filter_map(|line| line.strip_prefix("0::"));
    let value = unified
        .next()
        .filter(|value| unified.next().is_none() && value.starts_with('/'))
        .ok_or(SupervisorRecoveryError::InvalidPayloadIdentity)?;
    Ok(value.to_owned())
}

pub(crate) fn ensure_outside_boundary(
    pid: u32,
    boundary: &str,
) -> Result<(), SupervisorRecoveryError> {
    match read_pid_cgroup(pid) {
        Ok(value) if value == boundary || value.starts_with(&format!("{boundary}/")) => {
            Err(SupervisorRecoveryError::InvalidPayloadIdentity)
        }
        Ok(_) => Ok(()),
        Err(_) if !Path::new(&format!("/proc/{pid}")).exists() => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn cgroup_path(control_group: &str) -> Result<PathBuf, SupervisorRecoveryError> {
    if !control_group.starts_with('/') || control_group.contains("..") {
        return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
    }
    Ok(Path::new(CGROUP_ROOT).join(control_group.trim_start_matches('/')))
}

pub(crate) fn read_supervisor_boundary_state(
    control_group: &str,
) -> Result<SupervisorBoundaryState, SupervisorRecoveryError> {
    let path = cgroup_path(control_group)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SupervisorBoundaryState::Absent)
        }
        Ok(metadata) if metadata.is_dir() => {}
        _ => return Err(SupervisorRecoveryError::InvalidPayloadIdentity),
    }
    let events = match read_bounded_file(&path.join("cgroup.events")) {
        Ok(events) => events,
        Err(error) => return cgroup_read_failure(&path, error),
    };
    let populated =
        parse_populated(&events).ok_or(SupervisorRecoveryError::InvalidPayloadIdentity)?;
    let procs = match read_bounded_file(&path.join("cgroup.procs")) {
        Ok(procs) => procs,
        Err(error) => return cgroup_read_failure(&path, error),
    };
    if populated != 0 || procs.iter().any(|byte| !byte.is_ascii_whitespace()) {
        return Ok(SupervisorBoundaryState::Populated);
    }
    let entries = match fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(error) => return cgroup_read_failure(&path, error),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return cgroup_read_failure(&path, error),
        };
        if entry
            .file_type()
            .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?
            .is_dir()
            && !matches!(
                read_supervisor_boundary_state_from_path(&entry.path())?,
                SupervisorBoundaryState::Empty | SupervisorBoundaryState::Absent
            )
        {
            return Ok(SupervisorBoundaryState::Populated);
        }
    }
    Ok(SupervisorBoundaryState::Empty)
}

pub(crate) fn read_supervisor_boundary_state_from_path(
    path: &Path,
) -> Result<SupervisorBoundaryState, SupervisorRecoveryError> {
    let events = match read_bounded_file(&path.join("cgroup.events")) {
        Ok(events) => events,
        Err(error) => return cgroup_read_failure(path, error),
    };
    let procs = match read_bounded_file(&path.join("cgroup.procs")) {
        Ok(procs) => procs,
        Err(error) => return cgroup_read_failure(path, error),
    };
    if parse_populated(&events) != Some(0) || procs.iter().any(|byte| !byte.is_ascii_whitespace()) {
        return Ok(SupervisorBoundaryState::Populated);
    }
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => return cgroup_read_failure(path, error),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return cgroup_read_failure(path, error),
        };
        if entry
            .file_type()
            .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?
            .is_dir()
            && read_supervisor_boundary_state_from_path(&entry.path())?
                == SupervisorBoundaryState::Populated
        {
            return Ok(SupervisorBoundaryState::Populated);
        }
    }
    Ok(SupervisorBoundaryState::Empty)
}

fn cgroup_read_failure(
    path: &Path,
    error: std::io::Error,
) -> Result<SupervisorBoundaryState, SupervisorRecoveryError> {
    if error.kind() == std::io::ErrorKind::NotFound && !path.exists() {
        Ok(SupervisorBoundaryState::Absent)
    } else {
        Err(SupervisorRecoveryError::InvalidPayloadIdentity)
    }
}

pub(crate) fn read_bounded_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_CGROUP_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CGROUP_FILE_BYTES {
        return Err(std::io::Error::other(
            "cgroup file exceeds bounded read limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn parse_populated(bytes: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(bytes).ok()?;
    let values = text.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        match (fields.next(), fields.next(), fields.next()) {
            (Some("populated"), Some(value), None) => value.parse::<u8>().ok(),
            _ => None,
        }
    });
    let values: Vec<u8> = values.collect();
    match values.as_slice() {
        [value @ 0..=1] => Some(*value),
        _ => None,
    }
}

pub(crate) fn read_process_credentials(pid: u32) -> Result<(u32, u32), SupervisorRecoveryError> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?;
    let parse = |prefix: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|line| line.split_ascii_whitespace().next())
            .and_then(|value| value.parse::<u32>().ok())
    };
    match (parse("Uid:"), parse("Gid:")) {
        (Some(uid), Some(gid)) if uid != 0 && gid != 0 => Ok((uid, gid)),
        _ => Err(SupervisorRecoveryError::InvalidPayloadIdentity),
    }
}

/// Necessary metadata checks only; these do not prove ACLs, immutability,
/// library provenance, deployment policy or executable authenticity.
pub(crate) fn verify_probe_executable_metadata(
    pid: u32,
    expected: (u64, u64),
) -> Result<(), SupervisorRecoveryError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(format!("/proc/{pid}/exe"))
        .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o6000 != 0
        || metadata.mode() & 0o111 == 0
        || metadata.nlink() != 1
        || (metadata.dev(), metadata.ino()) != expected
    {
        return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
    }
    Ok(())
}

/// A point-in-time negative check, not proof of future anti-intervention or
/// of deployment policy. Missing or ambiguous proc fields are rejected.
pub(crate) fn verify_probe_status(
    pid: u32,
    uid: u32,
    gid: u32,
) -> Result<(), SupervisorRecoveryError> {
    let bytes = read_bounded_file(Path::new(&format!("/proc/{pid}/status")))
        .map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| SupervisorRecoveryError::InvalidPayloadIdentity)?;
    if !probe_status_is_safe(text, uid, gid) {
        return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
    }
    Ok(())
}

include!("cgroup_state_layout.rs");
