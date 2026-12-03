// Necessary checks against the kernel's effective SELinux state. Even success
// is not authority to transfer: this does not enumerate all subjects, verify
// cgroup controls or prove that inherited/new IPC cannot export descriptors.
fn verify_effective_selinux_probe_preconditions(pid: u32) -> Result<(), SessionError> {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_void};
    if pid == 0 || pid > i32::MAX as u32 { return Err(SessionError::WorkerRecoveryIncomplete); }
    let lib = unsafe { libloading::Library::new("libselinux.so.1") }
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    unsafe {
        let enabled = lib.get::<unsafe extern "C" fn() -> c_int>(b"is_selinux_enabled\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let enforce = lib.get::<unsafe extern "C" fn() -> c_int>(b"security_getenforce\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        if enabled() != 1 || enforce() != 1 { return Err(SessionError::WorkerRecoveryIncomplete); }
        let getcon = lib.get::<unsafe extern "C" fn(*mut *mut c_char) -> c_int>(b"getcon\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let getpidcon = lib.get::<unsafe extern "C" fn(libc::pid_t, *mut *mut c_char) -> c_int>(b"getpidcon\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let freecon = lib.get::<unsafe extern "C" fn(*mut c_char)>(b"freecon\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let read_label = |get: &dyn Fn(*mut *mut c_char) -> c_int| -> Result<CString, SessionError> {
            let mut ptr = std::ptr::null_mut();
            let status = get(&mut ptr);
            if status != 0 || ptr.is_null() {
                if !ptr.is_null() { freecon(ptr); }
                return Err(SessionError::WorkerRecoveryIncomplete);
            }
            let bytes = CStr::from_ptr(ptr).to_bytes();
            let value = if bytes.len() <= 4096 { CString::new(bytes).ok() } else { None };
            freecon(ptr);
            value.ok_or(SessionError::WorkerRecoveryIncomplete)
        };
        let launcher = read_label(&|out| getcon(out))?;
        let probe = read_label(&|out| getpidcon(pid as libc::pid_t, out))?;
        if selinux_context_type(launcher.as_bytes()) != Some("niralis_t")
            || selinux_context_type(probe.as_bytes()) != Some("niralis_i1c_probe_t") {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        let check = lib.get::<unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *const c_char, *mut c_void) -> c_int>(b"selinux_check_access\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let result = check(probe.as_ptr(), probe.as_ptr(), c"process".as_ptr(), c"ptrace".as_ptr(), std::ptr::null_mut());
        // Only a specific access denial is evidence of this one denied edge;
        // an unsupported class, policy query error or permissive decision fails.
        if result != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EACCES) {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
    }
    Ok(())
}

fn selinux_context_type(bytes: &[u8]) -> Option<&str> {
    let context = std::str::from_utf8(bytes).ok()?;
    if context.bytes().any(|b| b.is_ascii_control()) { return None; }
    let fields: Vec<_> = context.splitn(4, ':').collect();
    if fields.len() != 4 || fields.iter().any(|v| v.is_empty()) { return None; }
    Some(fields[2])
}

#[cfg(test)]
mod effective_selinux_preconditions_tests {
    use super::*;
    #[test]
    fn context_parser_refuses_ambiguous_and_malformed_labels() {
        assert_eq!(selinux_context_type(b"system_u:system_r:niralis_i1c_probe_t:s0:c1,c2"), Some("niralis_i1c_probe_t"));
        for bad in [b"a:b:c".as_slice(), b"a:b::s0", b"a:b:c:s0\n", b"a:b:c:\0"] {
            assert_eq!(selinux_context_type(bad), None);
        }
    }
    #[test]
    fn invalid_pid_never_becomes_authority() {
        assert!(verify_effective_selinux_probe_preconditions(0).is_err());
    }
}
