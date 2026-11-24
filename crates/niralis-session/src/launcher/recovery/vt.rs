use super::vt_verification::{validate_tty_device, validate_vt_identity};
use super::*;

#[repr(C)]
struct VtState {
    active: libc::c_ushort,
    signal: libc::c_ushort,
    state: libc::c_ushort,
}

pub(super) fn recover_virtual_terminal_raw(
    identity: &SupervisorVtIdentity,
) -> Result<(), SupervisorRecoveryError> {
    validate_vt_identity(identity)?;
    let path = format!("/dev/tty{}", identity.number);
    let c_path =
        CString::new(path.as_bytes()).map_err(|_| SupervisorRecoveryError::VtIdentityChanged)?;
    let tty_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if tty_fd < 0 {
        return Err(SupervisorRecoveryError::VtOpenFailed(last_errno()));
    }
    let tty_fd = unsafe { OwnedFd::from_raw_fd(tty_fd) };
    validate_tty_device(tty_fd.as_raw_fd(), identity)?;
    info!(
        vt = identity.number,
        previous_vt = identity.previous.number,
        "restoring session VT from supervisor recovery"
    );
    const KDSETMODE: libc::c_ulong = 0x4B3A;
    const KD_TEXT: libc::c_ulong = 0x00;
    const VT_SETMODE: libc::c_ulong = 0x5602;
    #[repr(C)]
    struct VtMode {
        mode: libc::c_char,
        waitv: libc::c_char,
        relsig: libc::c_short,
        acqsig: libc::c_short,
        frsig: libc::c_short,
    }
    let mode = VtMode {
        mode: 0,
        waitv: 0,
        relsig: 0,
        acqsig: 0,
        frsig: 0,
    };
    if unsafe { libc::ioctl(tty_fd.as_raw_fd(), KDSETMODE, KD_TEXT) } < 0
        || unsafe { libc::ioctl(tty_fd.as_raw_fd(), VT_SETMODE, &mode) } < 0
    {
        return Err(SupervisorRecoveryError::VtKernelRestoreFailed(last_errno()));
    }
    restore_default_selinux_context(&c_path)?;
    info!(tty = %path, "supervisor restored tty SELinux context");
    drop(tty_fd);
    info!(target = %path, "emergency VT target handles released");
    let console =
        CString::new("/dev/tty0").map_err(|_| SupervisorRecoveryError::VtIdentityChanged)?;
    let console_fd = unsafe {
        libc::open(
            console.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if console_fd < 0 {
        return Err(SupervisorRecoveryError::VtOpenFailed(last_errno()));
    }
    let console_fd = unsafe { OwnedFd::from_raw_fd(console_fd) };
    const VT_ACTIVATE: libc::c_ulong = 0x5606;
    if unsafe {
        libc::ioctl(
            console_fd.as_raw_fd(),
            VT_ACTIVATE,
            identity.previous.number as libc::c_int,
        )
    } < 0
    {
        return Err(SupervisorRecoveryError::VtActivationFailed(last_errno()));
    }
    wait_for_previous_vt_activation(console_fd.as_raw_fd(), identity.previous.number)?;
    info!(
        expected_previous_vt = identity.previous.number,
        active_vt = active_vt_number(console_fd.as_raw_fd())?,
        "supervisor confirmed VT activation before disallocation"
    );
    let proof =
        super::vt_preconditions::prove_vt_reusable_preconditions(console_fd.as_raw_fd(), identity)?;
    info!(
        target_vt = proof.target_vt,
        previous_vt = proof.previous_vt,
        active_vt = proof.active_vt,
        state_mask = proof.state_mask,
        captured_at_boottime_ns = proof.captured_at_boottime_ns,
        "supervisor proved VT reusable preconditions"
    );
    disallocate_virtual_terminal_with_console(console_fd.as_raw_fd(), identity.number)?;
    info!("emergency VT recovery complete");
    Ok(())
}

fn vt_state(console_fd: RawFd) -> Result<VtState, SupervisorRecoveryError> {
    const VT_GETSTATE: libc::c_ulong = 0x5603;
    let mut state = VtState {
        active: 0,
        signal: 0,
        state: 0,
    };
    if unsafe { libc::ioctl(console_fd, VT_GETSTATE, &mut state) } < 0 {
        Err(SupervisorRecoveryError::VtActivationFailed(last_errno()))
    } else {
        Ok(state)
    }
}

/// Live/provider compatibility entry point. SameBoot startup uses the typed
/// adapter below and never passes a primitive VT identity to this function.
pub(crate) fn recover_virtual_terminal(
    identity: &SupervisorVtIdentity,
) -> Result<(), SupervisorRecoveryError> {
    identity
        .execution_context
        .as_ref()
        .ok_or(SupervisorRecoveryError::VtIdentityChanged)?
        .authorizes_vt_recovery(&identity.seat, identity.number)
        .map_err(|_| SupervisorRecoveryError::VtIdentityChanged)?;
    recover_virtual_terminal_raw(identity)
}

pub(super) fn disallocate_virtual_terminal_with_console(
    console_fd: RawFd,
    target_vt: u32,
) -> Result<(), SupervisorRecoveryError> {
    const VT_DISALLOCATE: libc::c_ulong = 0x5608;
    info!(
        control_device = "/dev/tty0",
        target_vt, "requesting VT_DISALLOCATE"
    );
    if unsafe { libc::ioctl(console_fd, VT_DISALLOCATE, target_vt as libc::c_int) } < 0 {
        let errno = last_errno();
        warn!(vt = target_vt, active_vt = ?active_vt_number(console_fd).ok(), errno, "supervisor VT disallocation failed");
        return if errno == libc::EBUSY {
            Err(SupervisorRecoveryError::VtDisallocateBusy)
        } else {
            Err(SupervisorRecoveryError::VtDisallocateFailed(errno))
        };
    }
    Ok(())
}
#[path = "vt_post.rs"]
mod vt_post;
use vt_post::active_vt_number;
pub(crate) use vt_post::{
    last_errno, restore_default_selinux_context, wait_for_previous_vt_activation,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_vt_recovery_requires_exact_seat_binding() {
        let identity = SupervisorVtIdentity {
            seat: "seat0".to_owned(),
            number: 2,
            previous: CapturedPreviousVt { number: 1 },
            device_major: 4,
            device_minor: 2,
            execution_context: None,
        };
        assert_eq!(
            recover_virtual_terminal(&identity),
            Err(SupervisorRecoveryError::VtIdentityChanged)
        );
    }
}
