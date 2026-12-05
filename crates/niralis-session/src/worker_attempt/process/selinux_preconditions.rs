// Necessary checks against the kernel's effective SELinux state. Even success
// is not authority to transfer: this does not enumerate all subjects, verify
// cgroup controls or prove that inherited/new IPC cannot export descriptors.
#[repr(C)]
#[derive(Default)]
struct EffectiveAvDecision {
    allowed: u32,
    decided: u32,
    auditallow: u32,
    auditdeny: u32,
    seqno: u32,
    flags: u32,
}

// Unknown flags and missing decision bits are not a policy denial proof.
fn is_enforced_denial(decision: &EffectiveAvDecision, permission: u32) -> bool {
    permission.is_power_of_two() && decision.flags == 0
        && decision.decided & permission == permission
        && decision.allowed & permission == 0
}

// True selects launcher as source; false selects probe. Failure or absence of
// any one query is rejection. This is not the separate FD/migration proof.
fn required_probe_denials(mut denied: impl FnMut(bool, &'static std::ffi::CStr) -> bool) -> bool {
    [(false, c"ptrace"), (true, c"ptrace"), (false, c"fork"), (false, c"dyntransition")]
        .into_iter().all(|(launcher_source, permission)| denied(launcher_source, permission))
}

fn stable_policy_generation(generations: impl IntoIterator<Item = u32>) -> Option<u32> {
    let mut generations = generations.into_iter();
    let first = generations.next()?;
    if first == 0 || generations.any(|generation| generation != first) {
        None
    } else {
        Some(first)
    }
}

fn verify_effective_selinux_probe_preconditions(pid: u32) -> Result<u32, SessionError> {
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
        // Global enforcing does not exclude a per-domain permissive rule.
        // Ask the active kernel policy for the decision and its flags; this
        // one denial remains only a necessary condition, never authorization.
        let class_for = lib.get::<unsafe extern "C" fn(*const c_char) -> u16>(b"string_to_security_class\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let permission_for = lib.get::<unsafe extern "C" fn(u16, *const c_char) -> u32>(b"string_to_av_perm\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let compute = lib.get::<unsafe extern "C" fn(*const c_char, *const c_char, u16, u32, *mut EffectiveAvDecision) -> c_int>(b"security_compute_av_flags\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        let class = class_for(c"process".as_ptr());
        if class == 0 { return Err(SessionError::WorkerRecoveryIncomplete); }
        let check = lib.get::<unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *const c_char, *mut c_void) -> c_int>(b"selinux_check_access\0")
            .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
        // Separate intervention and in-process restrictions. These checks are
        // not an enumeration of outside domains, FD transfer, or migration.
        let mut generations = Vec::new();
        if !required_probe_denials(|launcher_source, permission_name| {
            let source = if launcher_source { &launcher } else { &probe };
            let permission = permission_for(class, permission_name.as_ptr());
            if !permission.is_power_of_two() { return false; }
            let mut decision = EffectiveAvDecision::default();
            if compute(source.as_ptr(), probe.as_ptr(), class, permission, &mut decision) != 0
                || !is_enforced_denial(&decision, permission) { return false; }
            generations.push(decision.seqno);
            let result = check(source.as_ptr(), probe.as_ptr(), c"process".as_ptr(), permission_name.as_ptr(), std::ptr::null_mut());
            result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES)
        }) { return Err(SessionError::WorkerRecoveryIncomplete); }
        stable_policy_generation(generations)
            .ok_or(SessionError::WorkerRecoveryIncomplete)
    }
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
    fn permissive_allowed_undecided_and_unknown_flags_are_refused() {
        let decision = |allowed, decided, flags| EffectiveAvDecision { allowed, decided, flags, ..Default::default() };
        assert!(is_enforced_denial(&decision(0, 4, 0), 4));
        assert!(!is_enforced_denial(&decision(4, 4, 0), 4));
        assert!(!is_enforced_denial(&decision(0, 0, 0), 4));
        assert!(!is_enforced_denial(&decision(0, 4, 1), 4));
        assert!(!is_enforced_denial(&decision(0, 4, 2), 4));
        assert!(!is_enforced_denial(&decision(0, 4, 0), 0));
        assert!(!is_enforced_denial(&decision(0, 6, 0), 6));
    }
    #[test]
    fn every_required_intervention_and_self_restriction_is_mandatory() {
        let mut seen = Vec::new();
        assert!(required_probe_denials(|launcher, name| { seen.push((launcher, name.to_bytes().to_vec())); true }));
        assert_eq!(seen.len(), 4);
        for rejected in 0..seen.len() {
            let mut index = 0;
            assert!(!required_probe_denials(|_, _| { let ok = index != rejected; index += 1; ok }));
        }
        assert_eq!(seen[0], (false, b"ptrace".to_vec()));
        assert_eq!(seen[1], (true, b"ptrace".to_vec()));
        assert_eq!(seen[2], (false, b"fork".to_vec()));
        assert_eq!(seen[3], (false, b"dyntransition".to_vec()));
    }
    #[test]
    fn invalid_pid_never_becomes_authority() {
        assert!(verify_effective_selinux_probe_preconditions(0).is_err());
    }

    #[test]
    fn policy_decisions_must_share_a_nonzero_generation() {
        assert_eq!(stable_policy_generation([7, 7, 7, 7]), Some(7));
        assert_eq!(stable_policy_generation([7, 8, 7, 7]), None);
        assert_eq!(stable_policy_generation([0, 0, 0, 0]), None);
        assert_eq!(stable_policy_generation([]), None);
    }
}
