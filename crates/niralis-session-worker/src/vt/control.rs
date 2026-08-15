
fn release_allocated_terminal(
    operations: &mut dyn VtReleaseOperations,
    allocated: u32,
    previous: u32,
    wait: Duration,
) -> Result<(), VirtualTerminalError> {
    prepare_allocated_terminal(operations, allocated, previous, wait)?;
    operations.disallocate(allocated).map_err(|errno| {
        VirtualTerminalError::CleanupOperationFailed {
            stage: "disallocate",
            errno,
        }
    })
}

fn prepare_allocated_terminal(
    operations: &mut dyn VtReleaseOperations,
    allocated: u32,
    previous: u32,
    wait: Duration,
) -> Result<(), VirtualTerminalError> {
    let active =
        operations
            .active()
            .map_err(|errno| VirtualTerminalError::CleanupOperationFailed {
                stage: "query_active",
                errno,
            })?;
    if active == allocated {
        operations.activate(previous).map_err(|errno| {
            VirtualTerminalError::CleanupOperationFailed {
                stage: "restore_previous",
                errno,
            }
        })?;
        let deadline = Instant::now() + wait;
        loop {
            let active = operations.active().map_err(|errno| {
                VirtualTerminalError::CleanupOperationFailed {
                    stage: "confirm_previous",
                    errno,
                }
            })?;
            if active == previous {
                break;
            }
            if Instant::now() >= deadline {
                return Err(VirtualTerminalError::CleanupTimedOut);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    operations.close_terminal();
    Ok(())
}

#[repr(C)]
struct VtState {
    active: libc::c_ushort,
    signal: libc::c_ushort,
    state: libc::c_ushort,
}

fn read_vt_state(fd: RawFd) -> Result<VtState, libc::c_int> {
    let mut state = VtState {
        active: 0,
        signal: 0,
        state: 0,
    };
    if unsafe { libc::ioctl(fd, VT_GETSTATE, &mut state) } < 0 {
        Err(last_errno())
    } else {
        Ok(state)
    }
}

fn vt_cleanup_snapshot(
    target_vt: u32,
    previous_vt: u32,
    before_close: niralis_session::VtTargetStateSnapshot,
    target_closed_at_boottime_ns: u64,
    inspection_failures: Vec<niralis_session::VtCleanupInspectionFailure>,
    state: VtState,
) -> niralis_session::VtCleanupSnapshot {
    let target_in_use = (target_vt < u16::BITS).then(|| {
        let bit = 1_u16 << target_vt;
        state.state & bit != 0
    });
    niralis_session::VtCleanupSnapshot {
        target_vt,
        previous_vt,
        before_close,
        target_closed_at_boottime_ns,
        captured_at_boottime_ns: boottime_ns(),
        active_vt: u32::from(state.active),
        state_mask: state.state,
        target_is_foreground: u32::from(state.active) == target_vt,
        target_in_use,
        inspection_failures,
    }
}

fn capture_target_state(
    fd: RawFd,
) -> (
    niralis_session::VtTargetStateSnapshot,
    Vec<niralis_session::VtCleanupInspectionFailure>,
) {
    const VT_GETMODE: libc::c_ulong = 0x5601;
    const KDGETMODE: libc::c_ulong = 0x4B3B;
    #[repr(C)]
    struct VtMode {
        mode: libc::c_char,
        waitv: libc::c_char,
        relsig: libc::c_short,
        acqsig: libc::c_short,
        frsig: libc::c_short,
    }
    let mut failures = Vec::new();
    let mut mode = VtMode {
        mode: 0,
        waitv: 0,
        relsig: 0,
        acqsig: 0,
        frsig: 0,
    };
    let vt_mode = if unsafe { libc::ioctl(fd, VT_GETMODE, &mut mode) } < 0 {
        push_snapshot_failure(
            &mut failures,
            niralis_session::VtCleanupInspectionStage::VtGetMode,
        );
        None
    } else {
        Some(niralis_session::VtModeSnapshot {
            mode: mode.mode,
            waitv: mode.waitv,
            relsig: mode.relsig,
            acqsig: mode.acqsig,
            frsig: mode.frsig,
        })
    };
    let mut kd_mode = 0;
    let kd_mode = if unsafe { libc::ioctl(fd, KDGETMODE, &mut kd_mode) } < 0 {
        push_snapshot_failure(
            &mut failures,
            niralis_session::VtCleanupInspectionStage::KdGetMode,
        );
        None
    } else {
        Some(kd_mode)
    };
    let session_id = snapshot_process_group_value(
        unsafe { libc::tcgetsid(fd) },
        &mut failures,
        niralis_session::VtCleanupInspectionStage::SessionId,
    );
    let foreground_pgid = snapshot_process_group_value(
        unsafe { libc::tcgetpgrp(fd) },
        &mut failures,
        niralis_session::VtCleanupInspectionStage::ForegroundPgid,
    );
    (
        niralis_session::VtTargetStateSnapshot {
            captured_at_boottime_ns: boottime_ns(),
            vt_mode,
            kd_mode,
            session_id,
            foreground_pgid,
        },
        failures,
    )
}

fn snapshot_process_group_value(
    value: libc::pid_t,
    failures: &mut Vec<niralis_session::VtCleanupInspectionFailure>,
    stage: niralis_session::VtCleanupInspectionStage,
) -> Option<i32> {
    if value < 0 {
        push_snapshot_failure(failures, stage);
        None
    } else {
        Some(value)
    }
}

fn push_snapshot_failure(
    failures: &mut Vec<niralis_session::VtCleanupInspectionFailure>,
    stage: niralis_session::VtCleanupInspectionStage,
) {
    if failures.len() < 8 {
        failures.push(niralis_session::VtCleanupInspectionFailure {
            stage,
            errno: last_errno(),
        });
    }
}

fn boottime_ns() -> u64 {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
        return 0;
    }
    u64::try_from(value.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(value.tv_nsec).unwrap_or(0))
}

fn open_device(path: &CStr) -> Result<OwnedFd, VirtualTerminalError> {
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(VirtualTerminalError::DeviceOpenFailed {
            path: path.to_string_lossy().into_owned(),
            errno: last_errno(),
        });
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: RawFd) -> Result<libc::stat, VirtualTerminalError> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(VirtualTerminalError::DeviceMetadataFailed(last_errno()));
    }
    Ok(stat)
}

fn last_errno() -> libc::c_int {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}
