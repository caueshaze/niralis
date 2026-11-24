use super::*;

const VT_REUSABLE_TIMEOUT: Duration = Duration::from_secs(2);
const VT_STATE_SAMPLE_INTERVAL: Duration = Duration::from_millis(10);

#[repr(C)]
struct VtState {
    active: libc::c_ushort,
    signal: libc::c_ushort,
    state: libc::c_ushort,
}

pub(super) fn prove_vt_reusable_preconditions(
    console_fd: RawFd,
    identity: &SupervisorVtIdentity,
) -> Result<VtReusablePreconditionProof, SupervisorRecoveryError> {
    wait_until_target_vt_unused(console_fd, identity)?;
    let provenance = inspect_vt_busy(identity.number, &[]);
    let final_state = vt_state(console_fd)?;
    let target_in_use = target_vt_in_use(final_state.state, identity.number)
        .ok_or(SupervisorRecoveryError::VtReusablePreconditionUnproven)?;
    if u32::from(final_state.active) != identity.previous.number
        || u32::from(final_state.active) == identity.number
        || target_in_use
        || provenance.observed_active_vt != Some(identity.previous.number)
        || provenance.target_is_foreground != Some(false)
        || !matches!(
            provenance.classification,
            crate::VtBusyClassification::KernelBusyUnattributed
        )
    {
        warn!(
            target_vt = identity.number,
            previous_vt = identity.previous.number,
            active_vt = final_state.active,
            state_mask = final_state.state,
            target_in_use,
            classification = ?provenance.classification,
            visible_holders = provenance.visible_holders.len(),
            inspection_failures = provenance.inspection_failures.len(),
            "VT reusable preconditions are not proven"
        );
        return Err(SupervisorRecoveryError::VtReusablePreconditionUnproven);
    }
    Ok(VtReusablePreconditionProof {
        target_vt: identity.number,
        previous_vt: identity.previous.number,
        active_vt: u32::from(final_state.active),
        state_mask: final_state.state,
        captured_at_boottime_ns: boottime_ns(),
    })
}

fn wait_until_target_vt_unused(
    console_fd: RawFd,
    identity: &SupervisorVtIdentity,
) -> Result<VtState, SupervisorRecoveryError> {
    let deadline = MonotonicTimer::arm(VT_REUSABLE_TIMEOUT)
        .map_err(|_| SupervisorRecoveryError::VtReusablePreconditionUnproven)?;
    let sampler = arm_periodic_timer(VT_STATE_SAMPLE_INTERVAL)?;
    loop {
        let state = vt_state(console_fd)?;
        let target_in_use = validate_vt_state(&state, identity)?;
        if !target_in_use {
            return Ok(state);
        }
        let mut descriptors = [
            libc::pollfd {
                fd: sampler.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: deadline.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) };
        if result < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return Err(SupervisorRecoveryError::VtReusablePreconditionUnproven);
        }
        drain_timer(sampler.as_raw_fd());
        let state = vt_state(console_fd)?;
        if !validate_vt_state(&state, identity)? {
            info!(
                target_vt = identity.number,
                previous_vt = identity.previous.number,
                active_vt = state.active,
                state_mask = state.state,
                "target VT became unused within the monotonic teardown barrier"
            );
            return Ok(state);
        }
        if descriptors[1].revents & libc::POLLIN != 0 {
            warn!(
                target_vt = identity.number,
                previous_vt = identity.previous.number,
                active_vt = state.active,
                state_mask = state.state,
                timeout_ms = VT_REUSABLE_TIMEOUT.as_millis(),
                "target VT remained in use until the teardown deadline"
            );
            return Err(SupervisorRecoveryError::VtReusablePreconditionTimedOut);
        }
    }
}

fn validate_vt_state(
    state: &VtState,
    identity: &SupervisorVtIdentity,
) -> Result<bool, SupervisorRecoveryError> {
    if u32::from(state.active) != identity.previous.number
        || u32::from(state.active) == identity.number
    {
        return Err(SupervisorRecoveryError::VtReusablePreconditionUnproven);
    }
    target_vt_in_use(state.state, identity.number)
        .ok_or(SupervisorRecoveryError::VtReusablePreconditionUnproven)
}

fn arm_periodic_timer(interval: Duration) -> Result<OwnedFd, SupervisorRecoveryError> {
    let fd = unsafe {
        libc::timerfd_create(
            libc::CLOCK_MONOTONIC,
            libc::TFD_CLOEXEC | libc::TFD_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(SupervisorRecoveryError::VtReusablePreconditionUnproven);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let interval = libc::timespec {
        tv_sec: interval.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_nsec: interval.subsec_nanos() as libc::c_long,
    };
    let specification = libc::itimerspec {
        it_interval: interval,
        it_value: interval,
    };
    if unsafe { libc::timerfd_settime(fd.as_raw_fd(), 0, &specification, std::ptr::null_mut()) } < 0
    {
        return Err(SupervisorRecoveryError::VtReusablePreconditionUnproven);
    }
    Ok(fd)
}

fn drain_timer(fd: RawFd) {
    let mut expirations = 0_u64;
    let _ = unsafe {
        libc::read(
            fd,
            (&mut expirations as *mut u64).cast(),
            std::mem::size_of::<u64>(),
        )
    };
}

fn target_vt_in_use(state_mask: u16, target_vt: u32) -> Option<bool> {
    (target_vt < u16::BITS).then(|| state_mask & (1_u16 << target_vt) != 0)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_vt_bit_is_decoded_without_aliasing() {
        assert_eq!(target_vt_in_use(1 << 2, 2), Some(true));
        assert_eq!(target_vt_in_use(1 << 2, 3), Some(false));
        assert_eq!(target_vt_in_use(u16::MAX, 16), None);
    }

    #[test]
    fn reusable_state_requires_previous_foreground_and_target_unused() {
        let identity = SupervisorVtIdentity {
            seat: "seat0".to_owned(),
            number: 2,
            previous: CapturedPreviousVt { number: 1 },
            device_major: 4,
            device_minor: 2,
            execution_context: None,
        };
        assert_eq!(
            validate_vt_state(
                &VtState {
                    active: 1,
                    signal: 0,
                    state: 1 << 1,
                },
                &identity,
            ),
            Ok(false)
        );
        assert_eq!(
            validate_vt_state(
                &VtState {
                    active: 1,
                    signal: 0,
                    state: (1 << 1) | (1 << 2),
                },
                &identity,
            ),
            Ok(true)
        );
    }
}
