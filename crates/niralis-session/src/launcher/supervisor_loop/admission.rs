use super::*;
use crate::launcher::seat_discovery::{LogindSeatSnapshot, ValidatedLogindSeat};
use crate::launcher::seat_execution::{
    SeatConsoleBinding, TtyDeviceIdentity, ValidatedSeatDeviceInventory,
    ValidatedSeatExecutionContext, ValidatedVtBinding,
};
use std::collections::BTreeMap;

#[derive(Debug)]
struct AttachedPrecommitRuntime {
    binding: PreCommitRuntimeBinding,
    store: std::sync::Arc<std::sync::Mutex<PreCommitRuntimeStore>>,
}

impl AttachedPrecommitRuntime {
    // This entry point remains dormant until a verified no-export producer is
    // connected to the direct-probe lifecycle.
    #[allow(dead_code)]
    fn mark_direct_transfer_possible(
        &mut self,
        attempt: crate::attempt_cancel::AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError> {
        self.binding = self
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .mark_disposal_required(self.binding.clone(), attempt, transfer)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        Ok(())
    }

    #[allow(dead_code)]
    fn persist_direct_disposal_proof(
        &mut self,
        proof: &crate::attempt_cancel::DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError> {
        self.binding = self
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .persist_disposal_proof(self.binding.clone(), proof)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        Ok(())
    }

    fn remove(&self) -> Result<(), SessionError> {
        self.store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .remove(&self.binding)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)
    }
}

/// The only capability that can move a seat from `Free` into a pre-commit
/// lifecycle.  It is deliberately neither `Clone` nor `Copy`.
#[derive(Debug)]
pub(in crate::launcher) struct AdmissionLease {
    seat: String,
    attempt_id: u64,
    lifecycle_id: String,
    generation: u64,
    previous_vt: CapturedPreviousVt,
    device_inventory: Option<ValidatedSeatDeviceInventory>,
    precommit_runtime: Option<AttachedPrecommitRuntime>,
}

#[derive(Debug)]
pub(in crate::launcher) struct PendingLifecycleLease {
    seat: String,
    attempt_id: u64,
    lifecycle_id: String,
    generation: u64,
    device_inventory: Option<ValidatedSeatDeviceInventory>,
    precommit_runtime: Option<AttachedPrecommitRuntime>,
}

#[derive(Debug)]
pub(in crate::launcher) struct LaunchCommitReceipt {
    seat: String,
    attempt_id: u64,
    lifecycle_id: String,
    generation: u64,
    device_inventory: Option<ValidatedSeatDeviceInventory>,
    precommit_runtime: Option<AttachedPrecommitRuntime>,
}

#[derive(Debug)]
pub(in crate::launcher) struct RunningSeatReceipt {
    seat: String,
    lifecycle_id: String,
    generation: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::launcher) enum ReleaseOutcome {
    FreePublished {
        seat: String,
        lifecycle_id: String,
        seat_generation: u64,
    },
    SeatAbsent {
        seat: String,
        lifecycle_id: String,
        seat_generation: u64,
    },
}

#[derive(Debug)]
pub(in crate::launcher) struct RecoverySeatReceipt {
    seat: String,
    lifecycle_id: String,
    generation: u64,
    precommit_runtime: Option<AttachedPrecommitRuntime>,
}

/// A3-only capability proving that the durable recovery chain removed exactly
/// one record and may now publish the corresponding seat as free.
#[derive(Debug)]
pub(in crate::launcher) struct AdminFinalizationReceipt {
    seat: String,
    lifecycle_id: String,
    seat_generation: u64,
    recovery_record_id: String,
    finalization_sequence: u64,
}

#[derive(Debug)]
pub(in crate::launcher) enum AdmissionRollbackLease {
    Reserved(AdmissionLease),
    Pending(PendingLifecycleLease),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) enum RecoveryAdmissionState {
    Clear,
    SeatBlocked { seat: String, reason: &'static str },
    GloballyBlocked { reason: &'static str },
}

#[derive(Debug)]
enum AdmissionPhase {
    Free,
    Reserved {
        attempt_id: u64,
        lifecycle_id: String,
        generation: u64,
    },
    PendingLifecycle {
        attempt_id: u64,
        lifecycle_id: String,
        generation: u64,
    },
    LaunchCommitted {
        attempt_id: u64,
        lifecycle_id: String,
        generation: u64,
    },
}

#[derive(Debug)]
pub(in crate::launcher) struct SeatAdmissionController {
    seat: String,
    lifecycle: SeatLifecycle,
    /// Presence and discovery identity are controlled exclusively by the
    /// authoritative logind reconciliation path.  They are intentionally not
    /// inferred from a greeter request or configuration string.
    logind_identity: Option<ValidatedLogindSeat>,
    present: bool,
    reconciling: bool,
    generation: u64,
    next_attempt_id: u64,
    phase: AdmissionPhase,
}

/// Sole owner of runtime seat admission.  A controller is created only for an
/// explicitly named seat; there is deliberately no fallback or "first" seat.
#[derive(Debug, Default)]
pub(in crate::launcher) struct SeatRegistry {
    seats: BTreeMap<String, SeatAdmissionController>,
    global_recovery_state: Option<&'static str>,
    logind_owner: Option<String>,
    discovery_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::launcher) enum SeatRegistryReconciliationAction {
    Add { seat: String },
    Reappear { seat: String },
    MarkGone { seat: String },
    CancelPrecommit { seat: String, lifecycle_id: String },
    TransferToA3 { seat: String, lifecycle_id: String },
    KeepBlocked { seat: String },
}

/// An inspectable, side-effect-free result of diffing a complete authoritative
/// snapshot.  Signals never provide this plan directly.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(in crate::launcher) struct SeatRegistryReconciliationPlan {
    pub(crate) actions: Vec<SeatRegistryReconciliationAction>,
}

#[allow(clippy::result_large_err)]
pub(in crate::launcher) trait AdmissionCommitter {
    fn commit_admission(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)>;
    fn cancel_admission(&mut self, lease: AdmissionRollbackLease) -> Result<(), SessionError>;
}

impl AdmissionCommitter for SeatAdmissionController {
    fn commit_admission(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)> {
        self.commit(lease, recovery)
    }
    fn cancel_admission(&mut self, lease: AdmissionRollbackLease) -> Result<(), SessionError> {
        self.cancel(lease)
    }
}

impl AdmissionCommitter for SeatRegistry {
    fn commit_admission(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)> {
        self.commit(lease, recovery)
    }
    fn cancel_admission(&mut self, lease: AdmissionRollbackLease) -> Result<(), SessionError> {
        self.cancel(lease)
    }
}

impl<T: AdmissionCommitter> AdmissionCommitter for std::sync::MutexGuard<'_, T> {
    fn commit_admission(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)> {
        (**self).commit_admission(lease, recovery)
    }
    fn cancel_admission(&mut self, lease: AdmissionRollbackLease) -> Result<(), SessionError> {
        (**self).cancel_admission(lease)
    }
}

impl SeatRegistry {
    pub(in crate::launcher) fn observe(&self, seat: &str) -> crate::SeatObservation {
        use niralis_protocol::SeatAvailability as Availability;
        let unknown = |availability| crate::SeatObservation {
            identity: None,
            availability,
        };
        if self.discovery_blocked {
            return unknown(Availability::UnknownIdentity);
        }
        let Some(controller) = self.seats.get(seat) else {
            return unknown(Availability::SeatAbsent);
        };
        if !controller.present {
            return unknown(Availability::SeatAbsent);
        }
        let Some(identity) = controller
            .logind_identity
            .as_ref()
            .filter(|i| i.id == seat && self.logind_owner.as_deref() == Some(i.owner.as_str()))
        else {
            return unknown(Availability::UnknownIdentity);
        };
        crate::SeatObservation {
            identity: Some(crate::SeatObservationIdentity {
                seat: seat.to_owned(),
                owner: identity.owner.clone(),
                object_path: identity.object_path.clone(),
                seat_epoch: controller.generation,
                properties: (identity.active, identity.can_graphical, identity.can_tty),
                devices: identity
                    .devices
                    .iter()
                    .map(|device| {
                        (
                            match device.class {
                                crate::launcher::seat_discovery::LogindSeatDeviceClass::Drm => 0,
                                crate::launcher::seat_discovery::LogindSeatDeviceClass::Input => 1,
                                crate::launcher::seat_discovery::LogindSeatDeviceClass::Tty => 2,
                            },
                            device.major,
                            device.minor,
                            device.sysfs_path.clone(),
                            device.seat.clone(),
                        )
                    })
                    .collect(),
            }),
            availability: if controller.reconciling || self.global_recovery_state.is_some() {
                Availability::RecoveryBlocked
            } else if controller.is_free() && matches!(controller.phase, AdmissionPhase::Free) {
                Availability::Available
            } else {
                Availability::Occupied
            },
        }
    }

    pub(in crate::launcher) fn current_generation(&self, seat: &str) -> Option<u64> {
        self.seats
            .get(seat)
            .and_then(SeatAdmissionController::current_generation)
    }
    pub(in crate::launcher::supervisor_loop) fn discovered_seats(&self) -> Vec<String> {
        self.seats.keys().cloned().collect()
    }

    /// Replaces the recovery snapshot obtained from the durable recovery
    /// authority.  Normal admission calls must never clear a global block.
    pub(in crate::launcher) fn set_recovery_snapshot(&mut self, recovery: &RecoveryAdmissionState) {
        self.global_recovery_state = match recovery {
            RecoveryAdmissionState::GloballyBlocked { reason } => Some(*reason),
            _ => None,
        };
    }

    fn existing_mut(&mut self, seat: &str) -> Result<&mut SeatAdmissionController, SessionError> {
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        if !self.seats.contains_key(seat) && !seat.is_empty() {
            self.seats
                .insert(seat.to_owned(), synthetic_test_controller(seat));
        }
        self.seats
            .get_mut(seat)
            .ok_or(SessionError::SessionSeatUnavailable)
    }

    pub(in crate::launcher) fn from_logind_snapshot(snapshot: LogindSeatSnapshot) -> Self {
        let mut registry = Self {
            seats: BTreeMap::new(),
            global_recovery_state: None,
            logind_owner: None,
            discovery_blocked: false,
        };
        let _ = registry.apply_logind_snapshot(snapshot);
        registry
    }

    /// Apply only a complete, owner-stable snapshot.  Newly seen seats remain
    /// non-admitting until `finish_reconciliation` has checked A3/A4 recovery.
    pub(in crate::launcher) fn apply_logind_snapshot(
        &mut self,
        snapshot: LogindSeatSnapshot,
    ) -> SeatRegistryReconciliationPlan {
        let owner_changed = self
            .logind_owner
            .as_deref()
            .is_some_and(|owner| owner != snapshot.owner);
        self.logind_owner = Some(snapshot.owner.clone());
        let mut plan = SeatRegistryReconciliationPlan::default();
        let observed: BTreeMap<_, _> = snapshot
            .seats
            .into_iter()
            .map(|seat| (seat.id.clone(), seat))
            .collect();
        for (seat, identity) in &observed {
            match self.seats.get_mut(seat) {
                None => {
                    self.seats.insert(
                        seat.clone(),
                        SeatAdmissionController::from_logind(identity.clone()),
                    );
                    plan.actions
                        .push(SeatRegistryReconciliationAction::Add { seat: seat.clone() });
                }
                Some(controller)
                    if !controller.present
                        || owner_changed
                        || controller.logind_identity.as_ref().is_none_or(|old| {
                            old.object_path != identity.object_path || old.owner != identity.owner
                        }) =>
                {
                    controller.reappear(identity.clone());
                    plan.actions
                        .push(SeatRegistryReconciliationAction::Reappear { seat: seat.clone() });
                }
                Some(controller) => controller.logind_identity = Some(identity.clone()),
            }
        }
        for (seat, controller) in &mut self.seats {
            if observed.contains_key(seat) {
                continue;
            }
            match controller.mark_gone() {
                GoneTransition::Gone => plan
                    .actions
                    .push(SeatRegistryReconciliationAction::MarkGone { seat: seat.clone() }),
                GoneTransition::A3(lifecycle_id) => {
                    plan.actions
                        .push(SeatRegistryReconciliationAction::TransferToA3 {
                            seat: seat.clone(),
                            lifecycle_id,
                        })
                }
                GoneTransition::CancelPrecommit(lifecycle_id) => {
                    plan.actions
                        .push(SeatRegistryReconciliationAction::CancelPrecommit {
                            seat: seat.clone(),
                            lifecycle_id,
                        })
                }
                GoneTransition::Blocked => plan
                    .actions
                    .push(SeatRegistryReconciliationAction::KeepBlocked { seat: seat.clone() }),
            }
        }
        // A complete stable snapshot is the only evidence that can lift the
        // temporary logind-owner barrier.  Individual seats still remain in
        // reconciliation until their recovery classification is checked.
        self.discovery_blocked = false;
        plan
    }

    pub(in crate::launcher) fn block_for_logind_owner_change(&mut self) {
        self.discovery_blocked = true;
        for controller in self.seats.values_mut() {
            controller.reconciling = true;
        }
    }

    /// Recovery has completed for a present, validated seat.  This is the
    /// *only* path that makes a discovered/reappeared seat admitting.
    pub(in crate::launcher) fn finish_reconciliation(
        &mut self,
        seat: &str,
        recovery: RecoveryAdmissionState,
    ) -> Result<(), SessionError> {
        if let RecoveryAdmissionState::GloballyBlocked { reason } = recovery {
            self.global_recovery_state = Some(reason);
        }
        if self.global_recovery_state.is_some()
            || !matches!(recovery, RecoveryAdmissionState::Clear)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let controller = self.existing_mut(seat)?;
        if !controller.present || controller.logind_identity.is_none() || !controller.reconciling {
            return Err(SessionError::SessionSeatUnavailable);
        }
        controller.reconciling = false;
        Ok(())
    }

    pub(in crate::launcher) fn reserve(
        &mut self,
        seat: &str,
        lifecycle_id: String,
        recovery: RecoveryAdmissionState,
        previous_vt: CapturedPreviousVt,
    ) -> Result<AdmissionLease, SessionError> {
        if let RecoveryAdmissionState::GloballyBlocked { reason } = recovery {
            self.global_recovery_state = Some(reason);
        }
        if self.global_recovery_state.is_some() || self.discovery_blocked {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.existing_mut(seat)?
            .reserve(lifecycle_id, recovery, previous_vt)
    }

    pub(in crate::launcher) fn cancel(
        &mut self,
        lease: AdmissionRollbackLease,
    ) -> Result<(), SessionError> {
        let seat = match &lease {
            AdmissionRollbackLease::Reserved(lease) => lease.seat(),
            AdmissionRollbackLease::Pending(lease) => lease.seat(),
        }
        .to_owned();
        self.existing_mut(&seat)?.cancel(lease)
    }

    pub(super) fn cancel_retained(
        &mut self,
        lease: &mut AdmissionRollbackLease,
    ) -> Result<(), SessionError> {
        let seat = match &*lease {
            AdmissionRollbackLease::Reserved(value) => value.seat(),
            AdmissionRollbackLease::Pending(value) => value.seat(),
        }
        .to_owned();
        self.existing_mut(&seat)?.cancel_ref(lease)
    }

    #[allow(clippy::result_large_err)]
    pub(in crate::launcher) fn promote(
        &mut self,
        lease: AdmissionLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<(PendingLifecycleLease, CapturedPreviousVt), (SessionError, AdmissionLease)> {
        let seat = lease.seat().to_owned();
        if let RecoveryAdmissionState::GloballyBlocked { reason } = recovery {
            self.global_recovery_state = Some(reason);
        }
        if self.global_recovery_state.is_some() || self.discovery_blocked {
            return Err((SessionError::SessionSeatUnavailable, lease));
        }
        match self.existing_mut(&seat) {
            Ok(controller) => controller.promote(lease, recovery),
            Err(error) => Err((error, lease)),
        }
    }

    #[allow(clippy::result_large_err)]
    pub(in crate::launcher) fn commit(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)> {
        let seat = lease.seat().to_owned();
        if let RecoveryAdmissionState::GloballyBlocked { reason } = recovery {
            self.global_recovery_state = Some(reason);
        }
        if self.global_recovery_state.is_some() || self.discovery_blocked {
            return Err((SessionError::SessionSeatUnavailable, lease));
        }
        match self.existing_mut(&seat) {
            Ok(controller) => controller.commit(lease, recovery),
            Err(error) => Err((error, lease)),
        }
    }

    pub(in crate::launcher) fn matches_pending(&mut self, lease: &PendingLifecycleLease) -> bool {
        self.existing_mut(lease.seat())
            .is_ok_and(|controller| controller.matches_pending(lease))
    }

    pub(in crate::launcher) fn matches_reserved(&self, lease: &AdmissionLease) -> bool {
        self.seats
            .get(lease.seat())
            .is_some_and(|controller| controller.matches_reserved(lease))
    }

    /// Rebuild and validate the immutable VT execution capability immediately
    /// before payload persistence.  A stale logind snapshot, an unowned tty,
    /// or a non-VT seat therefore fails before launch commit.
    pub(in crate::launcher) fn validate_prepared_vt(
        &mut self,
        seat: &str,
        lifecycle_id: &str,
        vt_number: u32,
    ) -> Result<ValidatedSeatExecutionContext, SessionError> {
        let controller = self.existing_mut(seat)?;
        let AdmissionPhase::PendingLifecycle {
            lifecycle_id: active,
            generation,
            ..
        } = &controller.phase
        else {
            return Err(SessionError::SessionSeatUnavailable);
        };
        if active != lifecycle_id {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let identity = controller
            .logind_identity
            .as_ref()
            .filter(|identity| identity.can_tty)
            .ok_or(SessionError::SessionSeatUnavailable)?;
        let inventory = ValidatedSeatDeviceInventory::from_logind_snapshot(identity, *generation)
            .map_err(|_| SessionError::SessionSeatUnavailable)?;
        let tty = identity
            .devices
            .iter()
            .find(|device| {
                device.class == crate::launcher::seat_discovery::LogindSeatDeviceClass::Tty
                    && device.major == 4
                    && device.minor == vt_number
            })
            .ok_or(SessionError::SessionSeatUnavailable)?;
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| SessionError::SessionSeatUnavailable)?;
        let binding = ValidatedVtBinding::new(
            seat.to_owned(),
            *generation,
            vt_number,
            TtyDeviceIdentity {
                major: tty.major,
                minor: tty.minor,
                sysfs_path: tty.sysfs_path.clone(),
            },
            lifecycle_id.to_owned(),
            boot_id.trim().to_owned(),
            identity.owner.clone(),
            identity.generation,
        )
        .map_err(|_| SessionError::SessionSeatUnavailable)?;
        ValidatedSeatExecutionContext::new(
            seat.to_owned(),
            *generation,
            lifecycle_id.to_owned(),
            SeatConsoleBinding::VtBacked(binding),
            inventory,
        )
        .map_err(|_| SessionError::SessionSeatUnavailable)
    }

    pub(in crate::launcher) fn promote_committed_to_running(
        &mut self,
        receipt: LaunchCommitReceipt,
    ) -> Result<RunningSeatReceipt, SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .promote_committed_to_running(receipt)
    }

    pub(in crate::launcher) fn enter_recovery(
        &mut self,
        receipt: RunningSeatReceipt,
        phase: &'static str,
        reason: WorkerExitClassification,
    ) -> Result<RecoverySeatReceipt, SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .enter_recovery(receipt, phase, reason)
    }

    pub(in crate::launcher) fn enter_quarantine_from_pending(
        &mut self,
        receipt: PendingLifecycleLease,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .enter_quarantine_from_pending(receipt, stage, reason)
    }

    pub(in crate::launcher) fn pending_recovery(
        &mut self,
        lease: PendingLifecycleLease,
        phase: &'static str,
        reason: WorkerExitClassification,
    ) -> Result<RecoverySeatReceipt, SessionError> {
        let seat = lease.seat().to_owned();
        self.existing_mut(&seat)?
            .pending_recovery(lease, phase, reason)
    }

    pub(in crate::launcher) fn release_after_a3_finalization(
        &mut self,
        receipt: RecoverySeatReceipt,
    ) -> Result<(), SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .release_after_a3_finalization(receipt)
    }

    pub(in crate::launcher) fn release_running_after_a3_finalization(
        &mut self,
        receipt: RunningSeatReceipt,
    ) -> Result<ReleaseOutcome, SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .release_running_after_a3_finalization(receipt)
    }

    pub(in crate::launcher) fn enter_quarantine_from_running(
        &mut self,
        receipt: RunningSeatReceipt,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .enter_quarantine_from_running(receipt, stage, reason)
    }

    pub(in crate::launcher) fn enter_quarantine_from_recovery(
        &mut self,
        receipt: RecoverySeatReceipt,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        let seat = receipt.seat().to_owned();
        self.existing_mut(&seat)?
            .enter_quarantine_from_recovery(receipt, stage, reason)
    }

    pub(in crate::launcher) fn quarantine_pending_lifecycle(
        &mut self,
        seat: &str,
        lifecycle_id: &str,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        self.existing_mut(seat)?
            .quarantine_pending_lifecycle(lifecycle_id, stage, reason)
    }

    pub(in crate::launcher) fn enter_quarantine_for_admin(
        &mut self,
        seat: &str,
        lifecycle_id: &str,
    ) -> Result<(), SessionError> {
        self.existing_mut(seat)?
            .enter_quarantine_for_admin(lifecycle_id)
    }

    pub(in crate::launcher) fn issue_admin_finalization_receipt(
        &mut self,
        seat: &str,
        removed: &RecordRemovedReceipt,
    ) -> Result<AdminFinalizationReceipt, SessionError> {
        self.existing_mut(seat)?
            .issue_admin_finalization_receipt(removed)
    }

    pub(in crate::launcher) fn release_after_admin_finalization(
        &mut self,
        receipt: AdminFinalizationReceipt,
    ) -> Result<(), SessionError> {
        let seat = receipt.seat.clone();
        self.existing_mut(&seat)?
            .release_after_admin_finalization(receipt)
    }

    #[cfg(test)]
    pub(in crate::launcher) fn is_free(&self, seat: &str) -> bool {
        self.seats
            .get(seat)
            .is_some_and(SeatAdmissionController::is_free)
    }
}

#[cfg(any(
    test,
    feature = "integration-test-control",
    feature = "supervisor-test-fixtures"
))]
fn synthetic_test_controller(seat: &str) -> SeatAdmissionController {
    use crate::launcher::seat_discovery::{
        LogindSeatDevice, LogindSeatDeviceClass, SeatDiscoveryGeneration,
    };
    let generation = SeatDiscoveryGeneration(1);
    SeatAdmissionController {
        seat: seat.to_owned(),
        lifecycle: SeatLifecycle::Free,
        logind_identity: Some(ValidatedLogindSeat {
            owner: "test-logind-owner".to_owned(),
            id: seat.to_owned(),
            object_path: format!("/test/{seat}"),
            generation,
            active: true,
            can_graphical: true,
            can_tty: true,
            devices: vec![
                LogindSeatDevice {
                    class: LogindSeatDeviceClass::Tty,
                    major: 4,
                    minor: 1,
                    sysfs_path: "/sys/class/tty/tty1".to_owned(),
                    seat: seat.to_owned(),
                    generation,
                },
                LogindSeatDevice {
                    class: LogindSeatDeviceClass::Tty,
                    major: 4,
                    minor: 2,
                    sysfs_path: "/sys/class/tty/tty2".to_owned(),
                    seat: seat.to_owned(),
                    generation,
                },
            ],
        }),
        present: true,
        reconciling: false,
        generation: 1,
        next_attempt_id: 1,
        phase: AdmissionPhase::Free,
    }
}

impl SeatAdmissionController {
    fn current_generation(&self) -> Option<u64> {
        (self.present && !self.reconciling && self.logind_identity.is_some() && self.generation > 0)
            .then_some(self.generation)
    }
    #[allow(dead_code)]
    pub(in crate::launcher) fn new(seat: impl Into<String>, lifecycle: SeatLifecycle) -> Self {
        let generation = if matches!(&lifecycle, SeatLifecycle::Free) {
            0
        } else {
            1
        };
        Self {
            seat: seat.into(),
            lifecycle,
            logind_identity: None,
            present: true,
            reconciling: false,
            generation,
            next_attempt_id: 1,
            phase: AdmissionPhase::Free,
        }
    }

    fn from_logind(identity: ValidatedLogindSeat) -> Self {
        Self {
            seat: identity.id.clone(),
            lifecycle: SeatLifecycle::Free,
            logind_identity: Some(identity),
            present: true,
            reconciling: true,
            generation: 1,
            next_attempt_id: 1,
            phase: AdmissionPhase::Free,
        }
    }

    fn reappear(&mut self, identity: ValidatedLogindSeat) {
        self.logind_identity = Some(identity);
        self.present = true;
        self.reconciling = true;
        self.generation = self.generation.wrapping_add(1).max(1);
    }

    pub(in crate::launcher) fn reserve(
        &mut self,
        lifecycle_id: String,
        recovery: RecoveryAdmissionState,
        previous_vt: CapturedPreviousVt,
    ) -> Result<AdmissionLease, SessionError> {
        if lifecycle_id.is_empty()
            || !self.present
            || self.reconciling
            || (!cfg!(test) && self.logind_identity.is_none())
            || !matches!(recovery, RecoveryAdmissionState::Clear)
            || !matches!(self.phase, AdmissionPhase::Free)
            || !matches!(self.lifecycle, SeatLifecycle::Free)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let attempt_id = self.next_attempt_id;
        let generation = self.generation.wrapping_add(1);
        let device_inventory = self
            .logind_identity
            .as_ref()
            .map(|identity| {
                ValidatedSeatDeviceInventory::from_logind_snapshot(identity, generation)
            })
            .transpose()
            .map_err(|_| SessionError::SessionSeatUnavailable)?;
        self.next_attempt_id = self.next_attempt_id.wrapping_add(1).max(1);
        self.generation = generation;
        self.phase = AdmissionPhase::Reserved {
            attempt_id,
            lifecycle_id: lifecycle_id.clone(),
            generation,
        };
        Ok(AdmissionLease {
            seat: self.seat.clone(),
            attempt_id,
            lifecycle_id,
            generation,
            previous_vt,
            device_inventory,
            precommit_runtime: None,
        })
    }

    #[allow(clippy::result_large_err)]
    pub(in crate::launcher) fn promote(
        &mut self,
        lease: AdmissionLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<(PendingLifecycleLease, CapturedPreviousVt), (SessionError, AdmissionLease)> {
        if !matches!(recovery, RecoveryAdmissionState::Clear)
            || !self.matches_reserved(&lease)
            || (!cfg!(test) && lease.device_inventory.is_none())
        {
            return Err((SessionError::SessionSeatUnavailable, lease));
        }
        self.phase = AdmissionPhase::PendingLifecycle {
            attempt_id: lease.attempt_id,
            lifecycle_id: lease.lifecycle_id.clone(),
            generation: lease.generation,
        };
        let pending = PendingLifecycleLease {
            seat: lease.seat.clone(),
            attempt_id: lease.attempt_id,
            lifecycle_id: lease.lifecycle_id.clone(),
            generation: lease.generation,
            device_inventory: lease.device_inventory,
            precommit_runtime: lease.precommit_runtime,
        };
        Ok((pending, lease.previous_vt))
    }

    #[allow(clippy::result_large_err)]
    pub(in crate::launcher) fn commit(
        &mut self,
        lease: PendingLifecycleLease,
        recovery: RecoveryAdmissionState,
    ) -> Result<LaunchCommitReceipt, (SessionError, PendingLifecycleLease)> {
        if !matches!(recovery, RecoveryAdmissionState::Clear)
            || !self.matches_pending(&lease)
            || (!cfg!(test) && lease.device_inventory.is_none())
        {
            return Err((SessionError::SessionSeatUnavailable, lease));
        }
        self.phase = AdmissionPhase::LaunchCommitted {
            attempt_id: lease.attempt_id,
            lifecycle_id: lease.lifecycle_id.clone(),
            generation: lease.generation,
        };
        Ok(LaunchCommitReceipt {
            seat: lease.seat,
            attempt_id: lease.attempt_id,
            lifecycle_id: lease.lifecycle_id,
            generation: lease.generation,
            device_inventory: lease.device_inventory,
            precommit_runtime: lease.precommit_runtime,
        })
    }

    pub(super) fn promote_committed_to_running(
        &mut self,
        mut receipt: LaunchCommitReceipt,
    ) -> Result<RunningSeatReceipt, SessionError> {
        let AdmissionPhase::LaunchCommitted {
            attempt_id,
            lifecycle_id,
            generation,
        } = &self.phase
        else {
            return Err(SessionError::WorkerProtocolFailed);
        };
        if receipt.seat != self.seat
            || receipt.attempt_id != *attempt_id
            || receipt.lifecycle_id != *lifecycle_id
            || receipt.generation != *generation
            || receipt.generation != self.generation
            || (!cfg!(test) && receipt.device_inventory.is_none())
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        receipt.remove_precommit_runtime()?;
        self.phase = AdmissionPhase::Free;
        self.lifecycle = SeatLifecycle::Active {
            lifecycle_id: receipt.lifecycle_id.clone(),
        };
        Ok(RunningSeatReceipt {
            seat: receipt.seat,
            lifecycle_id: receipt.lifecycle_id,
            generation: receipt.generation,
        })
    }

    pub(super) fn enter_recovery(
        &mut self,
        receipt: RunningSeatReceipt,
        phase: &'static str,
        reason: WorkerExitClassification,
    ) -> Result<RecoverySeatReceipt, SessionError> {
        if receipt.seat != self.seat
            || receipt.generation != self.generation
            || !matches!(&self.lifecycle, SeatLifecycle::Active { lifecycle_id } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.lifecycle = SeatLifecycle::Recovering {
            lifecycle_id: receipt.lifecycle_id.clone(),
            phase,
            reason,
        };
        Ok(RecoverySeatReceipt {
            seat: receipt.seat,
            lifecycle_id: receipt.lifecycle_id,
            generation: receipt.generation,
            precommit_runtime: None,
        })
    }

    pub(super) fn enter_quarantine_from_pending(
        &mut self,
        receipt: PendingLifecycleLease,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        if !self.matches_pending(&receipt) {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.phase = AdmissionPhase::Free;
        self.lifecycle = SeatLifecycle::Quarantined {
            lifecycle_id: receipt.lifecycle_id,
            stage,
            reason,
        };
        Ok(())
    }

    pub(super) fn quarantine_pending_lifecycle(
        &mut self,
        lifecycle_id: &str,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        if !matches!(&self.phase, AdmissionPhase::PendingLifecycle { lifecycle_id: current, .. } if current == lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.phase = AdmissionPhase::Free;
        self.lifecycle = SeatLifecycle::Quarantined {
            lifecycle_id: lifecycle_id.to_owned(),
            stage,
            reason,
        };
        Ok(())
    }

    pub(super) fn enter_quarantine_from_running(
        &mut self,
        receipt: RunningSeatReceipt,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        if receipt.seat != self.seat
            || receipt.generation != self.generation
            || !matches!(&self.lifecycle, SeatLifecycle::Active { lifecycle_id } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.lifecycle = SeatLifecycle::Quarantined {
            lifecycle_id: receipt.lifecycle_id,
            stage,
            reason,
        };
        Ok(())
    }

    pub(super) fn enter_quarantine_from_recovery(
        &mut self,
        receipt: RecoverySeatReceipt,
        stage: EmergencyRecoveryStage,
        reason: SupervisorRecoveryError,
    ) -> Result<(), SessionError> {
        if receipt.seat != self.seat
            || receipt.generation != self.generation
            || !matches!(&self.lifecycle, SeatLifecycle::Recovering { lifecycle_id, .. } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.lifecycle = SeatLifecycle::Quarantined {
            lifecycle_id: receipt.lifecycle_id,
            stage,
            reason,
        };
        Ok(())
    }

    pub(super) fn release_after_a3_finalization(
        &mut self,
        mut receipt: RecoverySeatReceipt,
    ) -> Result<(), SessionError> {
        if receipt.seat != self.seat
            || receipt.generation != self.generation
            || !matches!(&self.lifecycle, SeatLifecycle::Recovering { lifecycle_id, .. } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        if let Some(binding) = receipt.precommit_runtime.take() {
            binding.remove()?;
        }
        if self.present {
            self.lifecycle = SeatLifecycle::Free;
        }
        Ok(())
    }

    pub(super) fn release_running_after_a3_finalization(
        &mut self,
        receipt: RunningSeatReceipt,
    ) -> Result<ReleaseOutcome, SessionError> {
        if receipt.seat != self.seat
            || receipt.generation != self.generation
            || !matches!(&self.lifecycle, SeatLifecycle::Active { lifecycle_id } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        if !self.present {
            return Ok(ReleaseOutcome::SeatAbsent {
                seat: self.seat.clone(),
                lifecycle_id: receipt.lifecycle_id,
                seat_generation: self.generation,
            });
        }
        self.lifecycle = SeatLifecycle::Free;
        let seat = self.seat.clone();
        let lifecycle_id = receipt.lifecycle_id;
        let seat_generation = self.generation;
        tracing::info!(
            event = "seat_free_published",
            seat = %seat,
            lifecycle_id = %lifecycle_id,
            seat_generation,
            origin = "normal_logout",
            "seat lifecycle Free published after normal logout"
        );
        Ok(ReleaseOutcome::FreePublished {
            seat,
            lifecycle_id,
            seat_generation,
        })
    }

    pub(in crate::launcher) fn is_free(&self) -> bool {
        self.present && !self.reconciling && matches!(self.lifecycle, SeatLifecycle::Free)
    }

    pub(super) fn enter_quarantine_for_admin(
        &mut self,
        lifecycle_id: &str,
    ) -> Result<(), SessionError> {
        if lifecycle_id.is_empty() {
            return Err(SessionError::SessionSeatUnavailable);
        }
        if matches!(&self.lifecycle, SeatLifecycle::Quarantined { lifecycle_id: current, .. } if current == lifecycle_id)
        {
            return Ok(());
        }
        if !self.is_free() || !matches!(self.phase, AdmissionPhase::Free) {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        self.lifecycle = SeatLifecycle::Quarantined {
            lifecycle_id: lifecycle_id.to_owned(),
            stage: EmergencyRecoveryStage::VtRecovery,
            reason: SupervisorRecoveryError::VtDisallocateBusy,
        };
        Ok(())
    }
    pub(super) fn pending_recovery(
        &mut self,
        lease: PendingLifecycleLease,
        phase: &'static str,
        reason: WorkerExitClassification,
    ) -> Result<RecoverySeatReceipt, SessionError> {
        if !self.matches_pending(&lease) {
            return Err(SessionError::SessionSeatUnavailable);
        }
        self.phase = AdmissionPhase::Free;
        self.lifecycle = SeatLifecycle::Recovering {
            lifecycle_id: lease.lifecycle_id.clone(),
            phase,
            reason,
        };
        Ok(RecoverySeatReceipt {
            seat: lease.seat,
            lifecycle_id: lease.lifecycle_id,
            generation: lease.generation,
            precommit_runtime: lease.precommit_runtime,
        })
    }

    pub(super) fn issue_admin_finalization_receipt(
        &self,
        removed: &RecordRemovedReceipt,
    ) -> Result<AdminFinalizationReceipt, SessionError> {
        if removed.seat() != self.seat
            || !matches!(&self.lifecycle, SeatLifecycle::Quarantined { lifecycle_id, .. } if lifecycle_id == removed.lifecycle_id())
            || self.generation == 0
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        let lifecycle_id = match &self.lifecycle {
            SeatLifecycle::Quarantined { lifecycle_id, .. } => lifecycle_id.clone(),
            _ => return Err(SessionError::SessionSeatUnavailable),
        };
        Ok(AdminFinalizationReceipt {
            seat: removed.seat().to_owned(),
            lifecycle_id,
            seat_generation: self.generation,
            recovery_record_id: removed.record_id().to_owned(),
            finalization_sequence: removed.sequence(),
        })
    }

    pub(super) fn release_after_admin_finalization(
        &mut self,
        receipt: AdminFinalizationReceipt,
    ) -> Result<(), SessionError> {
        if receipt.seat != self.seat
            || receipt.seat_generation != self.generation
            || receipt.recovery_record_id.is_empty()
            || receipt.finalization_sequence == 0
            || !matches!(&self.lifecycle, SeatLifecycle::Quarantined { lifecycle_id, .. } if lifecycle_id == &receipt.lifecycle_id)
        {
            return Err(SessionError::SessionSeatUnavailable);
        }
        if self.present {
            self.lifecycle = SeatLifecycle::Free;
        }
        Ok(())
    }

    pub(in crate::launcher) fn cancel(
        &mut self,
        mut lease: AdmissionRollbackLease,
    ) -> Result<(), SessionError> {
        self.cancel_ref(&mut lease)
    }

    fn cancel_ref(&mut self, lease: &mut AdmissionRollbackLease) -> Result<(), SessionError> {
        let matches = match &*lease {
            AdmissionRollbackLease::Reserved(value) => self.matches_reserved(value),
            AdmissionRollbackLease::Pending(value) => self.matches_pending(value),
        };
        if !matches {
            // A removal invalidates the registry generation before the
            // transaction-owned guard gets a chance to run.  That guard still
            // owns the only pre-commit capability and must be allowed to
            // remove exactly its own durable binding.  It cannot change the
            // absent seat's phase or publish Free.
            if !self.present && self.matches_invalidated_removal_lease(lease) {
                return match &mut *lease {
                    AdmissionRollbackLease::Reserved(value) => value.remove_precommit_runtime(),
                    AdmissionRollbackLease::Pending(value) => value.remove_precommit_runtime(),
                };
            }
            return Err(SessionError::SessionSeatUnavailable);
        }
        match &mut *lease {
            AdmissionRollbackLease::Reserved(value) => value.remove_precommit_runtime()?,
            AdmissionRollbackLease::Pending(value) => value.remove_precommit_runtime()?,
        }
        self.phase = AdmissionPhase::Free;
        Ok(())
    }

    /// Consume a pre-commit lease after A4 cleanup has moved the runtime seat
    /// into recovery or quarantine.  This never publishes `Free` itself.
    fn matches_reserved(&self, lease: &AdmissionLease) -> bool {
        matches!(&self.phase, AdmissionPhase::Reserved { attempt_id, lifecycle_id, generation }
            if lease.seat == self.seat && lease.attempt_id == *attempt_id && lease.lifecycle_id == *lifecycle_id
                && lease.generation == *generation && lease.generation == self.generation)
    }

    fn matches_invalidated_removal_lease(&self, lease: &AdmissionRollbackLease) -> bool {
        match lease {
            AdmissionRollbackLease::Reserved(value) => {
                value.seat == self.seat && value.generation < self.generation
            }
            AdmissionRollbackLease::Pending(value) => {
                value.seat == self.seat && value.generation < self.generation
            }
        }
    }

    pub(super) fn matches_pending(&self, lease: &PendingLifecycleLease) -> bool {
        matches!(&self.phase, AdmissionPhase::PendingLifecycle { attempt_id, lifecycle_id, generation }
            if lease.seat == self.seat && lease.attempt_id == *attempt_id && lease.lifecycle_id == *lifecycle_id
                && lease.generation == *generation && lease.generation == self.generation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GoneTransition {
    Gone,
    A3(String),
    CancelPrecommit(String),
    Blocked,
}

impl SeatAdmissionController {
    fn mark_gone(&mut self) -> GoneTransition {
        if !self.present {
            return GoneTransition::Blocked;
        }
        self.present = false;
        self.reconciling = true;
        self.logind_identity = None;
        self.generation = self.generation.wrapping_add(1).max(1);
        match (&self.lifecycle, &self.phase) {
            (SeatLifecycle::Free, AdmissionPhase::Free) => GoneTransition::Gone,
            (
                SeatLifecycle::Active { lifecycle_id }
                | SeatLifecycle::Recovering { lifecycle_id, .. },
                _,
            ) => GoneTransition::A3(lifecycle_id.clone()),
            (SeatLifecycle::Quarantined { .. }, _) => GoneTransition::Blocked,
            (
                _,
                AdmissionPhase::Reserved { lifecycle_id, .. }
                | AdmissionPhase::PendingLifecycle { lifecycle_id, .. },
            ) => {
                let lifecycle_id = lifecycle_id.clone();
                self.phase = AdmissionPhase::Free;
                GoneTransition::CancelPrecommit(lifecycle_id)
            }
            _ => GoneTransition::Blocked,
        }
    }
}

impl AdmissionLease {
    pub(in crate::launcher) fn lifecycle_id(&self) -> &str {
        &self.lifecycle_id
    }

    pub(in crate::launcher) fn seat(&self) -> &str {
        &self.seat
    }

    pub(in crate::launcher) fn generation(&self) -> u64 {
        self.generation
    }

    pub(in crate::launcher) fn attempt_id(&self) -> u64 {
        self.attempt_id
    }

    pub(in crate::launcher) fn capability_attempt(&self) -> bool {
        self.precommit_runtime
            .as_ref()
            .is_some_and(|attached| attached.binding.capability_attempt())
    }

    pub(in crate::launcher) fn attach_precommit_runtime(
        &mut self,
        binding: PreCommitRuntimeBinding,
        store: std::sync::Arc<std::sync::Mutex<PreCommitRuntimeStore>>,
    ) -> Result<(), SessionError> {
        if binding.lifecycle_id() != self.lifecycle_id {
            return Err(SessionError::WorkerProtocolFailed);
        }
        self.precommit_runtime = Some(AttachedPrecommitRuntime { binding, store });
        Ok(())
    }

    #[allow(dead_code)]
    pub(in crate::launcher) fn mark_direct_transfer_possible(
        &mut self,
        attempt: crate::attempt_cancel::AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError> {
        self.precommit_runtime
            .as_mut()
            .ok_or(SessionError::PersistentRecoveryUnavailable)?
            .mark_direct_transfer_possible(attempt, transfer)
    }

    #[allow(dead_code)]
    pub(in crate::launcher) fn persist_direct_disposal_proof(
        &mut self,
        proof: &crate::attempt_cancel::DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError> {
        self.precommit_runtime
            .as_mut()
            .ok_or(SessionError::PersistentRecoveryUnavailable)?
            .persist_direct_disposal_proof(proof)
    }

    pub(in crate::launcher) fn record_profile_capture_intent(
        &mut self,
    ) -> Result<(), SessionError> {
        let Some(attached) = self.precommit_runtime.as_mut() else {
            return Err(SessionError::PersistentRecoveryUnavailable);
        };
        let next = attached
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .record_profile_capture_intent(&attached.binding)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        attached.binding = next;
        Ok(())
    }

    pub(in crate::launcher) fn verify_profile_stage_on_disk(
        &self,
        expected_stage: &str,
        min_sequence: u64,
    ) -> Result<(), SessionError> {
        let Some(attached) = self.precommit_runtime.as_ref() else {
            return Err(SessionError::PersistentRecoveryUnavailable);
        };
        attached
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .verify_profile_stage_on_disk(&attached.binding, expected_stage, min_sequence)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)
    }

    pub(in crate::launcher) fn update_precommit_runtime(
        &mut self,
        stage: &'static str,
        worker_id: Option<&str>,
        worker_pid: Option<u32>,
    ) -> Result<(), SessionError> {
        let Some(attached) = self.precommit_runtime.as_mut() else {
            return Ok(());
        };
        let next = attached
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .update_stage(attached.binding.clone(), stage, worker_id, worker_pid)
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        attached.binding = next;
        Ok(())
    }

    fn remove_precommit_runtime(&mut self) -> Result<(), SessionError> {
        let Some(binding) = self.precommit_runtime.as_ref() else {
            return Ok(());
        };
        binding.remove()?;
        self.precommit_runtime = None;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::launcher) struct PendingCleanupIdentity {
    seat: String,
    lifecycle_id: String,
    generation: u64,
    attempt_id: u64,
}

impl PendingLifecycleLease {
    pub(in crate::launcher) fn cleanup_identity(&self) -> PendingCleanupIdentity {
        PendingCleanupIdentity {
            seat: self.seat.clone(),
            lifecycle_id: self.lifecycle_id.clone(),
            generation: self.generation,
            attempt_id: self.attempt_id,
        }
    }
    pub(super) fn lifecycle_id(&self) -> &str {
        &self.lifecycle_id
    }

    pub(super) fn seat(&self) -> &str {
        &self.seat
    }

    pub(in crate::launcher) fn generation(&self) -> u64 {
        self.generation
    }

    pub(in crate::launcher) fn mark_direct_transfer_possible(
        &mut self,
        attempt: crate::attempt_cancel::AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> Result<(), SessionError> {
        self.precommit_runtime
            .as_mut()
            .ok_or(SessionError::PersistentRecoveryUnavailable)?
            .mark_direct_transfer_possible(attempt, transfer)
    }

    pub(in crate::launcher) fn persist_direct_disposal_proof(
        &mut self,
        proof: &crate::attempt_cancel::DirectCapabilityDisposalProof,
    ) -> Result<(), SessionError> {
        self.precommit_runtime
            .as_mut()
            .ok_or(SessionError::PersistentRecoveryUnavailable)?
            .persist_direct_disposal_proof(proof)
    }

    fn remove_precommit_runtime(&mut self) -> Result<(), SessionError> {
        let Some(binding) = self.precommit_runtime.as_ref() else {
            return Ok(());
        };
        binding.remove()?;
        self.precommit_runtime = None;
        Ok(())
    }
}

impl LaunchCommitReceipt {
    pub(super) fn seat(&self) -> &str {
        &self.seat
    }
    pub(in crate::launcher) fn mark_precommit_handoff_committed(
        &mut self,
    ) -> Result<(), SessionError> {
        let Some(attached) = self.precommit_runtime.as_mut() else {
            return Ok(());
        };
        let next = attached
            .store
            .lock()
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?
            .mark_handoff_committed(attached.binding.clone())
            .map_err(|_| SessionError::PersistentRecoveryUnavailable)?;
        attached.binding = next;
        Ok(())
    }

    fn remove_precommit_runtime(&mut self) -> Result<(), SessionError> {
        let Some(binding) = self.precommit_runtime.take() else {
            return Ok(());
        };
        binding.remove()
    }
}

impl RunningSeatReceipt {
    pub(super) fn seat(&self) -> &str {
        &self.seat
    }
}

impl RecoverySeatReceipt {
    pub(super) fn seat(&self) -> &str {
        &self.seat
    }
}

#[cfg(test)]
pub(crate) mod admin_receipt_tests {
    use super::*;

    fn quarantined() -> SeatAdmissionController {
        SeatAdmissionController::new(
            "seat0",
            SeatLifecycle::Quarantined {
                lifecycle_id: "recovery-lifecycle".into(),
                stage: EmergencyRecoveryStage::RecoveryRecordValidation,
                reason: SupervisorRecoveryError::BoundaryIdentityChanged,
            },
        )
    }

    fn receipt(lifecycle: &str, generation: u64, record: &str) -> AdminFinalizationReceipt {
        AdminFinalizationReceipt {
            seat: "seat0".into(),
            lifecycle_id: lifecycle.into(),
            seat_generation: generation,
            recovery_record_id: record.into(),
            finalization_sequence: 3,
        }
    }

    #[test]
    fn admin_release_requires_finalization_receipt() {
        let mut controller = quarantined();
        assert!(!controller.is_free());
        assert!(controller
            .release_after_admin_finalization(receipt("recovery-lifecycle", 1, "record"))
            .is_ok());
        assert!(controller.is_free());
    }

    #[test]
    pub(crate) fn foreign_admin_receipt_cannot_release_seat() {
        let mut controller = quarantined();
        assert!(controller
            .release_after_admin_finalization(receipt("foreign", 1, "record"))
            .is_err());
        assert!(!controller.is_free());
    }

    #[test]
    fn stale_admin_receipt_cannot_release_new_generation() {
        let mut controller = SeatAdmissionController::new("seat0", SeatLifecycle::Free);
        let lease = controller
            .reserve(
                "new".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        let _ = controller.cancel(AdmissionRollbackLease::Reserved(lease));
        let _ = controller
            .reserve(
                "newer".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        assert!(controller
            .release_after_admin_finalization(receipt("recovery-lifecycle", 1, "record"))
            .is_err());
    }

    #[test]
    fn admin_receipt_is_single_use() {
        let mut controller = quarantined();
        let first = receipt("recovery-lifecycle", 1, "record");
        assert!(controller.release_after_admin_finalization(first).is_ok());
        assert!(controller
            .release_after_admin_finalization(receipt("recovery-lifecycle", 1, "record"))
            .is_err());
    }

    #[test]
    fn lifecycle_string_cannot_release_admin_state() {
        let mut controller = quarantined();
        assert!(controller
            .release_after_admin_finalization(receipt("recovery-lifecycle", 1, "record"))
            .is_ok());
    }
}

#[cfg(test)]
mod running_release_tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(Arc::clone(&self.0))
        }
    }

    fn capture_events(run: impl FnOnce()) -> String {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        let bytes = capture.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    fn active() -> (SeatAdmissionController, RunningSeatReceipt) {
        let mut controller = SeatAdmissionController::new("seat0", SeatLifecycle::Free);
        let lease = controller
            .reserve(
                "lifecycle".into(),
                RecoveryAdmissionState::Clear,
                CapturedPreviousVt { number: 1 },
            )
            .unwrap();
        let (pending, _) = controller
            .promote(lease, RecoveryAdmissionState::Clear)
            .unwrap();
        let committed = controller
            .commit(pending, RecoveryAdmissionState::Clear)
            .unwrap();
        let receipt = controller.promote_committed_to_running(committed).unwrap();
        (controller, receipt)
    }

    #[test]
    fn valid_running_receipt_reports_exact_free_publication() {
        let (mut controller, receipt) = active();
        let mut outcome = None;
        let output = capture_events(|| {
            outcome = Some(controller.release_running_after_a3_finalization(receipt));
        });
        assert_eq!(
            outcome,
            Some(Ok(ReleaseOutcome::FreePublished {
                seat: "seat0".into(),
                lifecycle_id: "lifecycle".into(),
                seat_generation: 1,
            }))
        );
        assert_eq!(output.matches("seat_free_published").count(), 1);
        for field in [
            "seat=seat0",
            "lifecycle_id=lifecycle",
            "seat_generation=1",
            "origin=\"normal_logout\"",
        ] {
            assert!(output.contains(field), "missing {field} in {output}");
        }
        assert!(controller.is_free());
    }

    #[test]
    fn absent_seat_is_distinct_and_preserves_active_lifecycle() {
        let (mut controller, receipt) = active();
        controller.present = false;
        let mut outcome = None;
        let output = capture_events(|| {
            outcome = Some(controller.release_running_after_a3_finalization(receipt));
        });
        assert_eq!(
            outcome,
            Some(Ok(ReleaseOutcome::SeatAbsent {
                seat: "seat0".into(),
                lifecycle_id: "lifecycle".into(),
                seat_generation: 1,
            }))
        );
        assert!(!output.contains("seat_free_published"));
        assert!(
            matches!(controller.lifecycle, SeatLifecycle::Active { ref lifecycle_id } if lifecycle_id == "lifecycle")
        );
    }

    #[test]
    fn mismatched_receipts_and_duplicate_release_do_not_publish() {
        let (mut controller, receipt) = active();
        let output = capture_events(|| {
            for invalid in [
                RunningSeatReceipt {
                    seat: "other-seat".into(),
                    lifecycle_id: "lifecycle".into(),
                    generation: 1,
                },
                RunningSeatReceipt {
                    seat: "seat0".into(),
                    lifecycle_id: "lifecycle".into(),
                    generation: 2,
                },
                RunningSeatReceipt {
                    seat: "seat0".into(),
                    lifecycle_id: "other-lifecycle".into(),
                    generation: 1,
                },
            ] {
                assert_eq!(
                    controller.release_running_after_a3_finalization(invalid),
                    Err(SessionError::SessionSeatUnavailable)
                );
                assert!(!controller.is_free());
            }
            assert!(matches!(
                controller.release_running_after_a3_finalization(receipt),
                Ok(ReleaseOutcome::FreePublished { .. })
            ));
            assert_eq!(
                controller.release_running_after_a3_finalization(RunningSeatReceipt {
                    seat: "seat0".into(),
                    lifecycle_id: "lifecycle".into(),
                    generation: 1,
                }),
                Err(SessionError::SessionSeatUnavailable)
            );
        });
        assert_eq!(output.matches("seat_free_published").count(), 1);
    }
}
