use super::*;

pub(crate) fn reconcile_startup_vt(
    snapshot: RecoveryStateSnapshot,
    ledger: &mut PersistentRecoveryLedger,
    boundary_proof: Option<AuthorizedRecoveryBoundaryProof>,
    owner_watch: &OwnerWatch,
) -> Result<(), StartupRecoveryFailure> {
    let record = &snapshot.record;
    let vt = persisted_vt_identity(record)?;
    match record.operation_ledger.vt_disallocate {
        DurableVtFinalizationState::Confirmed { .. }
        | DurableVtFinalizationState::Retained { .. } => return Ok(()),
        DurableVtFinalizationState::Failed { failure_class, .. }
            if failure_class == libc::EBUSY =>
        {
            return Err(StartupRecoveryFailure::VtDisallocateBusy)
        }
        DurableVtFinalizationState::IntentPersisted { .. }
        | DurableVtFinalizationState::Failed { .. }
        | DurableVtFinalizationState::Indeterminate { .. } => {
            return Err(StartupRecoveryFailure::LogindIdentityChanged)
        }
        DurableVtFinalizationState::NotStarted => {}
    }
    let attempt = record.sequence.saturating_add(3);
    let proof = boundary_proof.ok_or(StartupRecoveryFailure::BoundaryIdentityChanged)?;
    let owner = owner_watch
        .stable_snapshot()
        .map_err(|_| StartupRecoveryFailure::SystemdOwnerChanged)?;
    let _validated =
        ValidatedRecoveryVtTarget::from_identity(&snapshot, vt.clone(), &proof, &owner)
            .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    let (next_snapshot, permit) = ledger
        .persist_recovery_intent_from_snapshot::<VtRecoveryOperation>(
            snapshot,
            "vt_disallocate",
            attempt,
        )
        .map_err(|_| StartupRecoveryFailure::UnsupportedRehydration)?;
    let authorized = proof.authorize_next_sequence(next_snapshot.record.sequence);
    let target =
        ValidatedRecoveryVtTarget::from_identity(&next_snapshot, vt.clone(), &authorized, &owner)
            .map_err(|_| StartupRecoveryFailure::BoundaryIdentityChanged)?;
    match SameBootVtEffects::recover(
        &next_snapshot.authority,
        target,
        &authorized,
        permit,
        owner_watch,
        &owner,
    ) {
        Ok(()) => ledger
            .operation_retained(&next_snapshot.record.lifecycle_id, attempt)
            .map_err(|_| StartupRecoveryFailure::UnsupportedRehydration),
        Err(SupervisorRecoveryError::VtDisallocateBusy) => {
            ledger
                .operation_failed(
                    &next_snapshot.record.lifecycle_id,
                    "vt_disallocate",
                    attempt,
                    libc::EBUSY,
                )
                .map_err(|_| StartupRecoveryFailure::UnsupportedRehydration)?;
            let provenance = inspect_vt_busy(
                vt.number,
                &[
                    VtKnownProcess {
                        pid: std::process::id(),
                        starttime: None,
                    },
                    VtKnownProcess {
                        pid: next_snapshot.record.worker_pid,
                        starttime: next_snapshot.record.worker_starttime,
                    },
                    VtKnownProcess {
                        pid: next_snapshot.record.launcher_pid,
                        starttime: None,
                    },
                    VtKnownProcess {
                        pid: next_snapshot.record.leader_pid.unwrap_or(0),
                        starttime: next_snapshot.record.leader_starttime,
                    },
                ],
            );
            ledger
                .record_vt_busy_provenance(&next_snapshot.record.lifecycle_id, provenance)
                .map_err(|_| StartupRecoveryFailure::UnsupportedRehydration)?;
            Err(StartupRecoveryFailure::VtDisallocateBusy)
        }
        Err(_) => Err(StartupRecoveryFailure::LogindIdentityChanged),
    }
}

pub(crate) fn persisted_vt_identity(
    record: &PersistentRecoveryRecord,
) -> Result<SupervisorVtIdentity, StartupRecoveryFailure> {
    let DurableConsoleIdentity::VtBacked(console) = &record.console_identity else {
        return Err(StartupRecoveryFailure::LogindIdentityChanged);
    };
    if console.schema_version != 1
        || console.seat != record.seat
        || console.seat_generation != record.seat_generation
        || console.lifecycle_id != record.lifecycle_id
        || console.boot_id != record.created_boot_id
        || console.target.tty.major != 4
        || console.target.tty.minor != console.target.number
        || console.previous.tty.major != 4
        || console.previous.tty.minor != console.previous.number
        || console.target.number == console.previous.number
    {
        return Err(StartupRecoveryFailure::LogindIdentityChanged);
    }
    if current_boot_id().map_err(|_| StartupRecoveryFailure::LogindIdentityChanged)?
        != console.boot_id
    {
        return Err(StartupRecoveryFailure::LogindIdentityChanged);
    }
    let snapshot = crate::launcher::seat_discovery::stable_logind_seat_snapshot()
        .map_err(|_| StartupRecoveryFailure::LogindIdentityChanged)?;
    if snapshot.owner != console.logind_owner {
        return Err(StartupRecoveryFailure::LogindIdentityChanged);
    }
    let seat = snapshot
        .seats
        .iter()
        .find(|seat| seat.id == console.seat && seat.owner == console.logind_owner && seat.can_tty)
        .ok_or(StartupRecoveryFailure::LogindIdentityChanged)?;
    let tty = seat
        .devices
        .iter()
        .find(|device| {
            matches!(
                device.class,
                crate::launcher::seat_discovery::LogindSeatDeviceClass::Tty
            ) && device.major == console.target.tty.major
                && device.minor == console.target.tty.minor
                && device.sysfs_path == console.target.tty.sysfs_path
        })
        .ok_or(StartupRecoveryFailure::LogindIdentityChanged)?;
    // Both endpoints are durable facts.  The previous VT is not an effectful
    // capability, but it must still name the same current tty before it can
    // participate in the activation/disallocation sequence.
    seat.devices
        .iter()
        .find(|device| {
            matches!(
                device.class,
                crate::launcher::seat_discovery::LogindSeatDeviceClass::Tty
            ) && device.major == console.previous.tty.major
                && device.minor == console.previous.tty.minor
                && device.sysfs_path == console.previous.tty.sysfs_path
        })
        .ok_or(StartupRecoveryFailure::LogindIdentityChanged)?;
    let inventory =
        crate::launcher::seat_execution::ValidatedSeatDeviceInventory::from_logind_snapshot(
            seat,
            console.seat_generation,
        )
        .map_err(|_| StartupRecoveryFailure::LogindIdentityChanged)?;
    let binding = crate::launcher::seat_execution::ValidatedVtBinding::new(
        console.seat.clone(),
        console.seat_generation,
        console.target.number,
        crate::launcher::seat_execution::TtyDeviceIdentity {
            major: tty.major,
            minor: tty.minor,
            sysfs_path: tty.sysfs_path.clone(),
        },
        console.lifecycle_id.clone(),
        console.boot_id.clone(),
        console.logind_owner.clone(),
        seat.generation,
    )
    .map_err(|_| StartupRecoveryFailure::LogindIdentityChanged)?;
    let execution_context = crate::launcher::seat_execution::ValidatedSeatExecutionContext::new(
        console.seat.clone(),
        console.seat_generation,
        console.lifecycle_id.clone(),
        crate::launcher::seat_execution::SeatConsoleBinding::VtBacked(binding),
        inventory,
    )
    .map_err(|_| StartupRecoveryFailure::LogindIdentityChanged)?;
    Ok(SupervisorVtIdentity {
        seat: console.seat.clone(),
        number: console.target.number,
        previous: CapturedPreviousVt {
            number: console.previous.number,
        },
        device_major: console.target.tty.major,
        device_minor: console.target.tty.minor,
        execution_context: Some(execution_context),
    })
}
