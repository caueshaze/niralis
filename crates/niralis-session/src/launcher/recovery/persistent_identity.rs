use super::*;
use std::fs;
use std::os::unix::fs::MetadataExt;

pub(super) fn durable_console_identity(
    payload: &SupervisorPreparedPayload,
    previous: &CapturedPreviousVt,
    seat_generation: u64,
) -> Option<DurableConsoleIdentity> {
    let binding = payload
        .vt
        .execution_context
        .as_ref()?
        .vt_binding()
        .ok()?
        .durable_facts();
    Some(DurableConsoleIdentity::VtBacked(DurableVtContext {
        schema_version: 1,
        boot_id: binding.boot_id,
        seat: binding.seat,
        seat_generation,
        lifecycle_id: binding.lifecycle_id,
        logind_owner: binding.logind_owner,
        target: DurableVtEndpoint {
            number: binding.vt_number,
            tty: DurableTtyIdentity {
                sysfs_path: binding.tty.sysfs_path,
                major: binding.tty.major,
                minor: binding.tty.minor,
            },
        },
        previous: DurableVtEndpoint {
            number: previous.number,
            tty: durable_tty_identity(previous.number)?,
        },
    }))
}
fn durable_tty_identity(number: u32) -> Option<DurableTtyIdentity> {
    if !(1..=63).contains(&number) {
        return None;
    }
    let sysfs_path = format!("/sys/class/tty/tty{number}");
    let dev = fs::read_to_string(format!("{sysfs_path}/dev")).ok()?;
    let (major, minor) = dev.trim().split_once(':')?;
    Some(DurableTtyIdentity {
        sysfs_path,
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
    })
}
pub(crate) fn current_boot_id() -> std::io::Result<String> {
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    if let Ok(override_id) = std::env::var("NIRALIS_TEST_BOOT_ID") {
        return Ok(override_id);
    }
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
pub(super) fn current_unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |v| v.as_secs())
}
pub(super) fn proc_starttime(pid: u32) -> Option<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()?
        .rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}
pub(super) fn proc_executable(pid: u32) -> Option<(u64, u64)> {
    fs::metadata(format!("/proc/{pid}/exe"))
        .ok()
        .map(|m| (m.dev(), m.ino()))
}
pub(super) fn proc_cgroup(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
}
