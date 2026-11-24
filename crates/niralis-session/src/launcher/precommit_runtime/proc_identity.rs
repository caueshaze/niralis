use super::*;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;

pub(crate) fn inspect_worker_identity(record: &PreCommitRuntimeRecord) -> WorkerIdentityStatus {
    let Some(pid) = record.worker_pid else {
        return if record.stage == "reserved" {
            WorkerIdentityStatus::Absent
        } else {
            WorkerIdentityStatus::Indeterminate
        };
    };
    let Some(starttime) = record.worker_starttime else {
        return WorkerIdentityStatus::Indeterminate;
    };
    let Some(executable) = record.worker_executable else {
        return WorkerIdentityStatus::Indeterminate;
    };
    let observed_starttime = match proc_starttime(pid) {
        Some(value) => value,
        None => {
            return match fs::metadata(format!("/proc/{pid}")) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    WorkerIdentityStatus::Absent
                }
                _ => WorkerIdentityStatus::Indeterminate,
            }
        }
    };
    if observed_starttime == starttime && proc_executable(pid) == Some(executable) {
        WorkerIdentityStatus::Exact
    } else {
        WorkerIdentityStatus::Indeterminate
    }
}

pub(crate) fn kill_exact_pid(record: &PreCommitRuntimeRecord) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let pid = record
        .worker_pid
        .ok_or_else(|| io::Error::other("missing worker pid"))?;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if inspect_worker_identity(record) != WorkerIdentityStatus::Exact {
        return Err(io::Error::other("worker identity changed before signaling"));
    }
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptor = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor, 1, 1000) };
    if result > 0 && descriptor.revents & libc::POLLIN != 0 {
        Ok(())
    } else {
        Err(io::Error::other("worker exit was not confirmed by pidfd"))
    }
}

pub(crate) fn proc_starttime(pid: u32) -> Option<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()?
        .rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

pub(crate) fn proc_executable(pid: u32) -> Option<(u64, u64)> {
    fs::metadata(format!("/proc/{pid}/exe"))
        .ok()
        .map(|m| (m.dev(), m.ino()))
}
