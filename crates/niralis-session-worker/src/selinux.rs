use std::ffi::{CStr, CString};

use libloading::Library;
use serde::{Deserialize, Serialize};

const MAX_SELINUX_CONTEXT_BYTES: usize = 4096;

/// A context obtained from pam_selinux's pending exec context. It is deliberately
/// opaque: callers may compare or apply it, but normal Debug output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamSelinuxExecContext(String);

impl std::fmt::Debug for PamSelinuxExecContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PamSelinuxExecContext([redacted])")
    }
}

impl PamSelinuxExecContext {
    pub(crate) fn new(value: String) -> Result<Self, SelinuxError> {
        if value.is_empty()
            || value.len() > MAX_SELINUX_CONTEXT_BYTES
            || value.as_bytes().contains(&0)
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(SelinuxError::InvalidContext);
        }
        // SELinux contexts have user:role:type:range shape, but an MLS/MCS
        // range itself may contain colons (for example s0-s0:c0.c1023).
        // Validate the fixed prefix and keep the range opaque.
        let mut fields = value.splitn(4, ':');
        if fields.by_ref().take(4).count() != 4 || fields.any(str::is_empty) {
            return Err(SelinuxError::InvalidContext);
        }
        Ok(Self(value))
    }

    pub(crate) fn matches(&self, observed: &PamSelinuxExecContext) -> bool {
        self.0 == observed.0
    }

    /// SELinux contexts are policy labels, not credentials.  Keep the normal
    /// Debug implementation redacted, but permit targeted audit logging when
    /// verifying PAM's post-exec label handoff.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn as_c_str(&self) -> Result<CString, SelinuxError> {
        CString::new(self.0.as_bytes()).map_err(|_| SelinuxError::InvalidContext)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelinuxError {
    Unavailable,
    QueryFailed,
    PendingContextMissing,
    InvalidContext,
    ClearFailed,
    ApplyFailed,
}

pub trait SelinuxContextManager: Send + Sync {
    /// `None` means SELinux is disabled. If enabled, a pending context is
    /// mandatory after pam_selinux has opened the session.
    fn capture_pending(&self) -> Result<Option<PamSelinuxExecContext>, SelinuxError>;
    fn clear_pending(&self) -> Result<(), SelinuxError>;
    fn apply_pending(&self, context: &PamSelinuxExecContext) -> Result<(), SelinuxError>;
    fn context_for_pid(&self, pid: u32) -> Result<PamSelinuxExecContext, SelinuxError>;
}

/// Keeps the resolved libselinux entry point alive across the capability
/// window. Preparing it does not apply or change the pending exec context.
pub struct PreparedSelinuxExec {
    _library: Library,
    setexeccon: unsafe extern "C" fn(*const libc::c_char) -> libc::c_int,
}

impl PreparedSelinuxExec {
    pub fn prepare() -> Result<Self, SelinuxError> {
        let library = unsafe {
            libloading::os::unix::Library::open(
                Some("libselinux.so.1"),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
            .map_err(|_| SelinuxError::Unavailable)?
        };
        Self::from_library(library.into())
    }

    fn from_library(library: Library) -> Result<Self, SelinuxError> {
        let function = unsafe {
            *library
                .get::<unsafe extern "C" fn(*const libc::c_char) -> libc::c_int>(b"setexeccon\0")
                .map_err(|_| SelinuxError::Unavailable)?
        };
        Ok(Self {
            _library: library,
            setexeccon: function,
        })
    }

    pub fn apply_pending(&self, context: &PamSelinuxExecContext) -> Result<(), SelinuxError> {
        let context = context.as_c_str()?;
        if unsafe { (self.setexeccon)(context.as_ptr()) } < 0 {
            return Err(SelinuxError::ApplyFailed);
        }
        Ok(())
    }
}

// The profile probe context is derived solely from the current trusted child
// context; it is never taken from the environment or from PAM's final context.
include!("selinux_profile.rs");
