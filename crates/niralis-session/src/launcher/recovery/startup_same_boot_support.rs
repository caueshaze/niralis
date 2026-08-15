use super::*;
#[path = "startup_runtime_release.rs"]
mod runtime_release;
#[allow(unused_imports)]
pub(crate) use runtime_release::*;
pub(crate) fn wait_for_boundary_empty(
    pin: &RecoveryPinnedInvocationUnit,
    owner_watch: &OwnerWatch,
    authority: &AuthoritySnapshot,
) -> Result<(), StartupRecoveryFailure> {
    let mut observer = CgroupEventsObserver::open(pin.control_group())
        .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    let timer = MonotonicTimer::arm(EMERGENCY_BOUNDARY_TIMEOUT)
        .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    loop {
        owner_watch
            .still_authorizes(authority)
            .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
        if matches!(
            pin.boundary_state()
                .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?,
            SupervisorBoundaryState::Empty | SupervisorBoundaryState::Absent
        ) {
            return Ok(());
        }
        let mut descriptors = [
            libc::pollfd {
                fd: observer.file.as_raw_fd(),
                events: libc::POLLPRI | libc::POLLERR,
                revents: 0,
            },
            libc::pollfd {
                fd: timer.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: owner_watch.event_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if unsafe { libc::poll(descriptors.as_mut_ptr(), 3, -1) } < 0 {
            return Err(StartupRecoveryFailure::BoundaryIdentityChanged);
        }
        if descriptors[1].revents & libc::POLLIN != 0 {
            return Err(StartupRecoveryFailure::BoundaryIdentityChanged);
        }
        if descriptors[2].revents & libc::POLLIN != 0 {
            owner_watch
                .still_authorizes(authority)
                .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
        }
        if descriptors[0].revents & (libc::POLLPRI | libc::POLLERR) != 0 {
            observer
                .refresh()
                .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
        }
    }
}
pub(crate) fn startup_boundary_proof(
    pin: &RecoveryPinnedInvocationUnit,
    owner_watch: &OwnerWatch,
    authority: &AuthoritySnapshot,
    snapshot: &RecoveryStateSnapshot,
) -> Result<RecoveryBoundaryEmptyProof, StartupRecoveryFailure> {
    owner_watch
        .still_authorizes(authority)
        .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
    pin.validate_owner()
        .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
    if !matches!(
        pin.boundary_state()
            .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?,
        SupervisorBoundaryState::Empty | SupervisorBoundaryState::Absent
    ) {
        return Err(StartupRecoveryFailure::BoundaryIdentityChanged);
    }
    ensure_outside_boundary(pin.worker_pid(), pin.control_group())
        .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    ensure_outside_boundary(pin.launcher_pid(), pin.control_group())
        .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    for _ in 0..2 {
        owner_watch
            .still_authorizes(authority)
            .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
        let observation = pin
            .revalidate(true)
            .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
        if !unit_is_terminal(&observation)
            && !matches!(
                pin.boundary_state()
                    .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?,
                SupervisorBoundaryState::Absent
            )
        {
            return Err(StartupRecoveryFailure::BoundaryIdentityChanged);
        }
    }
    owner_watch
        .still_authorizes(authority)
        .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
    pin.validate_owner()
        .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
    if !snapshot.validates() {
        return Err(StartupRecoveryFailure::BoundaryIdentityChanged);
    }
    Ok(RecoveryBoundaryEmptyProof::from_verified_boundary(
        snapshot, pin,
    ))
}
