#[cfg(test)]
mod direct_probe_status_tests {
    use super::*;
    const SAFE: &str = "Uid:\t1000 1000 1000 1000\nGid:\t1001 1001 1001 1001\nThreads:\t1\nTracerPid:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";
    #[test]
    fn status_requires_exact_credentials_no_tracer_one_thread_and_no_active_caps() {
        assert!(probe_status_is_safe(SAFE, 1000, 1001));
        for bad in [
            SAFE.replace("TracerPid:\t0", "TracerPid:\t42"),
            SAFE.replace("Threads:\t1", "Threads:\t2"),
            SAFE.replace("Uid:\t1000 1000 1000 1000", "Uid:\t1000 1000 0 1000"),
            SAFE.replace("Gid:\t1001 1001 1001 1001", "Gid:\t1001 1001 1001 0"),
            SAFE.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
            SAFE.replace("CapAmb:\t0000000000000000\n", ""),
            format!("{SAFE}TracerPid:\t0\n"),
            SAFE.replace("Threads:\t1", "Threads:\t1 2"),
        ] { assert!(!probe_status_is_safe(&bad, 1000, 1001), "{bad}"); }
    }
    #[test]
    fn real_single_thread_child_status_is_read_and_identity_mismatch_is_rejected() {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if uid == 0 || gid == 0 { return; }
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("30");
        unsafe {
            command.pre_exec(|| {
                #[repr(C)]
                struct Header { version: u32, pid: i32 }
                #[repr(C)]
                struct Data { effective: u32, permitted: u32, inheritable: u32 }
                let mut header = Header { version: 0x2008_0522, pid: 0 };
                let data = [Data { effective: 0, permitted: 0, inheritable: 0 }, Data { effective: 0, permitted: 0, inheritable: 0 }];
                if libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let pid = child.id();
        let correct = verify_probe_status(pid, uid, gid);
        let wrong = verify_probe_status(pid, uid, gid.wrapping_add(1));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(correct.is_ok());
        assert!(wrong.is_err());
        assert!(verify_probe_status(pid, uid, gid).is_err());
    }

    #[test]
    fn user_owned_probe_executable_is_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("untrusted-probe");
        std::fs::copy("/bin/sleep", &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        if metadata.uid() == 0 { return; }
        let mut child = std::process::Command::new(&path).arg("30").spawn().unwrap();
        let result = verify_probe_executable_metadata(child.id(), (metadata.dev(), metadata.ino()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn exited_or_unavailable_process_is_refused() {
        assert!(verify_probe_status(0, 1000, 1001).is_err());
    }
}
