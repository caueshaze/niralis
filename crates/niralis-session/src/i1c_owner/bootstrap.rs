use crate::i1c_policy_window::EffectivePolicyWindow;
use std::io;

pub(super) struct Bootstrap {
    pub(super) policy: EffectivePolicyWindow,
}

impl Bootstrap {
    pub(super) fn establish(parent: u32) -> io::Result<Self> {
        if parent <= 1
            || parent > i32::MAX as u32
            || unsafe { libc::getppid() } as u32 != parent
            || unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
            || unsafe { libc::getppid() } as u32 != parent
        {
            return Err(io::Error::other("owner parent identity"));
        }
        let context = std::fs::read_to_string("/proc/self/attr/current")?;
        if context.trim_end_matches(['\n', '\0']).split(':').nth(2) != Some("niralis_i1c_owner_t") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner domain required",
            ));
        }
        sanitize()?;
        let policy = EffectivePolicyWindow::open()?;
        Ok(Self { policy })
    }
}

/// Called only in the dedicated binary after exec, never in the daemon.
pub(super) fn sanitize() -> io::Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other("owner must be single threaded"));
    }
    for (fd, access) in [(0, libc::O_RDONLY), (1, libc::O_WRONLY)] {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if unsafe { libc::fstat(fd, &mut stat) } != 0
            || stat.st_mode & libc::S_IFMT != libc::S_IFIFO
            || flags < 0
            || flags & libc::O_ACCMODE != access
        {
            return Err(io::Error::other(
                "owner bootstrap requires directional pipes",
            ));
        }
    }
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            2u32,
            u32::MAX,
            libc::CLOSE_RANGE_UNSHARE,
        )
    } != 0
        || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // Keep no ambient/effective/permitted/inheritable capabilities. A root
    // owner can lease its root-owned file without CAP_LEASE.
    let header = [0x2008_0522u32, 0];
    let data = [0u32; 6];
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_refuses_invalid_parent_before_changing_process_state() {
        assert!(Bootstrap::establish(0).is_err());
    }
}
