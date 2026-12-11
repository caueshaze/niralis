fn profile_probe_context(current: &str) -> Result<String, SelinuxError> {
    if current.len() > MAX_SELINUX_CONTEXT_BYTES || current.bytes().any(|b| b.is_ascii_control()) {
        return Err(SelinuxError::InvalidContext);
    }
    let parts: Vec<_> = current.splitn(4, ':').collect();
    if parts.len() != 4 || parts.iter().any(|p| p.is_empty()) || parts[2] != "niralis_t" {
        return Err(SelinuxError::InvalidContext);
    }
    Ok(format!(
        "{}:{}:niralis_i1c_probe_t:{}",
        parts[0], parts[1], parts[3]
    ))
}

fn profile_selinux_library() -> Result<Library, SelinuxError> {
    let library = load()?;
    unsafe {
        if !enabled(&library)? {
            return Err(SelinuxError::Unavailable);
        }
        let enforce = library
            .get::<unsafe extern "C" fn() -> libc::c_int>(b"security_getenforce\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        if enforce() != 1 {
            return Err(SelinuxError::QueryFailed);
        }
    }
    Ok(library)
}

// Bootstrap runs in the already classified transient supervisor domain. It
// owns no executable capability and performs the unchanged user-bus audit.
pub(crate) fn prepare_profile_probe_bootstrap() -> Result<(), SelinuxError> {
    let library = profile_selinux_library()?;
    unsafe {
        let getcon = library.get::<unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int>(b"getcon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        let getexec = library.get::<unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int>(b"getexeccon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        let set = library.get::<unsafe extern "C" fn(*const libc::c_char) -> libc::c_int>(b"setexeccon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        if read_context(*getexec)?.is_some() { return Err(SelinuxError::InvalidContext); }
        let target = profile_probe_context(&read_context(*getcon)?.ok_or(SelinuxError::QueryFailed)?)?
            .replace(":niralis_i1c_probe_t:", ":niralis_i1c_supervisor_t:");
        let target_c = CString::new(target.as_bytes()).map_err(|_| SelinuxError::InvalidContext)?;
        if set(target_c.as_ptr()) != 0 || read_context(*getexec)?.as_deref() != Some(&target) {
            return Err(SelinuxError::ApplyFailed);
        }
    }
    Ok(())
}

/// One-way entry after the bootstrap audits and before Ready or any endpoint.
/// The kernel checks existing tracers at this transition. The target domain
/// has no dyntransition, fork, socket-write or external ptrace permission.
pub fn enter_profile_possession_domain() -> Result<(), SelinuxError> {
    if std::fs::read_dir("/proc/self/task").map_err(|_| SelinuxError::QueryFailed)?.count() != 1 {
        return Err(SelinuxError::QueryFailed);
    }
    let library = profile_selinux_library()?;
    unsafe {
        let getcon = library.get::<unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int>(b"getcon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        let set = library.get::<unsafe extern "C" fn(*const libc::c_char) -> libc::c_int>(b"setcon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        let current = read_context(*getcon)?.ok_or(SelinuxError::QueryFailed)?;
        let parts: Vec<_> = current.splitn(4, ':').collect();
        if parts.len() != 4 || parts[2] != "niralis_i1c_supervisor_t" {
            return Err(SelinuxError::InvalidContext);
        }
        let source = format!("{}:{}:niralis_t:{}", parts[0], parts[1], parts[3]);
        let target = profile_probe_context(&source)?;
        let target = CString::new(target).map_err(|_| SelinuxError::InvalidContext)?;
        if set(target.as_ptr()) != 0 { return Err(SelinuxError::ApplyFailed); }
    }
    verify_profile_probe_exec_context()
}

// Called by the profile probe after exec, before readiness. No pathname or
// inherited metadata substitutes for the kernel-reported process label.
pub fn verify_profile_probe_exec_context() -> Result<(), SelinuxError> {
    let library = profile_selinux_library()?;
    unsafe {
        let getcon = library
            .get::<unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int>(b"getcon\0")
            .map_err(|_| SelinuxError::Unavailable)?;
        let current = read_context(*getcon)?.ok_or(SelinuxError::QueryFailed)?;
        let parts: Vec<_> = current.splitn(4, ':').collect();
        if current.len() > MAX_SELINUX_CONTEXT_BYTES
            || current.bytes().any(|b| b.is_ascii_control())
            || parts.len() != 4
            || parts.iter().any(|p| p.is_empty())
            || parts[2] != "niralis_i1c_probe_t"
        {
            return Err(SelinuxError::InvalidContext);
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct LinuxSelinuxContextManager;

impl SelinuxContextManager for LinuxSelinuxContextManager {
    fn capture_pending(&self) -> Result<Option<PamSelinuxExecContext>, SelinuxError> {
        let library = load()?;
        unsafe {
            if !enabled(&library)? {
                return Ok(None);
            }
            let getexeccon = library
                .get::<unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int>(b"getexeccon\0")
                .map_err(|_| SelinuxError::Unavailable)?;
            read_context(*getexeccon)?
                .map(PamSelinuxExecContext::new)
                .transpose()?
                .ok_or(SelinuxError::PendingContextMissing)
                .map(Some)
        }
    }

    fn clear_pending(&self) -> Result<(), SelinuxError> {
        let library = load()?;
        unsafe {
            if !enabled(&library)? {
                return Ok(());
            }
            let setexeccon = library
                .get::<unsafe extern "C" fn(*const libc::c_char) -> libc::c_int>(b"setexeccon\0")
                .map_err(|_| SelinuxError::Unavailable)?;
            if setexeccon(std::ptr::null()) < 0 {
                return Err(SelinuxError::ClearFailed);
            }
            Ok(())
        }
    }

    fn apply_pending(&self, context: &PamSelinuxExecContext) -> Result<(), SelinuxError> {
        let library = load()?;
        unsafe {
            let setexeccon = library
                .get::<unsafe extern "C" fn(*const libc::c_char) -> libc::c_int>(b"setexeccon\0")
                .map_err(|_| SelinuxError::Unavailable)?;
            let context = context.as_c_str()?;
            if setexeccon(context.as_ptr()) < 0 {
                return Err(SelinuxError::ApplyFailed);
            }
            Ok(())
        }
    }

    fn context_for_pid(&self, pid: u32) -> Result<PamSelinuxExecContext, SelinuxError> {
        let library = load()?;
        unsafe {
            if !enabled(&library)? {
                return Err(SelinuxError::QueryFailed);
            }
            let getpidcon = library
                .get::<unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> libc::c_int>(
                    b"getpidcon\0",
                )
                .map_err(|_| SelinuxError::Unavailable)?;
            read_context_with_pid(*getpidcon, pid)?
                .map(PamSelinuxExecContext::new)
                .transpose()?
                .ok_or(SelinuxError::QueryFailed)
        }
    }
}

fn load() -> Result<Library, SelinuxError> {
    unsafe { Library::new("libselinux.so.1").map_err(|_| SelinuxError::Unavailable) }
}

#[path = "selinux/context.rs"]
mod context;

use context::{enabled, read_context, read_context_with_pid};
