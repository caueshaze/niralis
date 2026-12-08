use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_OPERATION_ID: AtomicU64 = AtomicU64::new(1);

pub fn next_cancel_operation_id() -> u64 {
    let id = NEXT_OPERATION_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        NEXT_OPERATION_ID.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptCancelIdentity {
    instance_id: u64,
    pub request_id: u64,
    pub attempt_id: u64,
}

impl AttemptCancelIdentity {
    pub fn new(request_id: u64, attempt_id: u64) -> Result<Self, AttemptCancelError> {
        if request_id == 0 || attempt_id == 0 {
            return Err(AttemptCancelError::InvalidIdentity);
        }
        let id = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        if id == 0 || id == u64::MAX {
            return Err(AttemptCancelError::IdentityExhausted);
        }
        Ok(Self {
            instance_id: id,
            request_id,
            attempt_id,
        })
    }

    pub fn instance_id(self) -> u64 {
        self.instance_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptCancelPhase {
    PreAdmission,
    CommitAuthorized,
    CancelRequested,
    CancelAccepted,
    ReserveInFlight,
    AdmittingReserved,
    SpawnInFlight,
    PayloadPreparationInFlight,
    RecoveryInFlight,
    RecoveryCompleted,
    RecoveryFailed,
    RecoveryIndeterminate,
    Committed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptCancelError {
    InvalidIdentity,
    IdentityExhausted,
    IdentityMismatch,
    InvalidTransition,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellationRequest {
    Accepted,
    AlreadyRequested,
    RejectedCommitted,
    RejectedTerminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Completed,
    Failed,
    Indeterminate,
}

pub type AbortHook = Arc<dyn Fn() + Send + Sync>;

struct Inner {
    phase: AttemptCancelPhase,
    operation: Option<u64>,
    effect_active: bool,
    arbiter_reservation_active: bool,
    worker_abort: Option<AbortHook>,
    pam_abort: Option<AbortHook>,
    pending_executable: Option<PendingExecutable>,
    pending_owner_selection: Option<niralis_discovery::PreparedSessionLaunch>,
    unsent_executable_disposed_digest: Option<[u8; 32]>,
    executable_capture_disallowed: bool,
    remote_executable_unconfirmed: bool,
    direct_executable_unconfirmed: bool,
    direct_disposal_binding: Option<DirectCapabilityBinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirectCapabilityBinding {
    binding: [u8; 32],
    verity_digest: [u8; 32],
    probe_pid: u32,
}

struct PendingExecutable {
    fd: std::os::fd::OwnedFd,
    verity_digest: [u8; 32],
    selection: Option<niralis_discovery::PreparedSessionLaunch>,
    sent: bool,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("phase", &self.phase)
            .field("operation", &self.operation)
            .field("effect_active", &self.effect_active)
            .field("has_worker_abort", &self.worker_abort.is_some())
            .field("has_pam_abort", &self.pam_abort.is_some())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AttemptCancelState {
    identity: AttemptCancelIdentity,
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Clone)]
pub struct AttemptCancelHandle(AttemptCancelState);

impl AttemptCancelState {
    pub fn new(identity: AttemptCancelIdentity) -> (Self, AttemptCancelHandle) {
        let state = Self {
            identity,
            inner: Arc::new(Mutex::new(Inner {
                phase: AttemptCancelPhase::PreAdmission,
                operation: None,
                effect_active: false,
                arbiter_reservation_active: false,
                worker_abort: None,
                pam_abort: None,
                pending_executable: None,
                pending_owner_selection: None,
                unsent_executable_disposed_digest: None,
                executable_capture_disallowed: false,
                remote_executable_unconfirmed: false,
                direct_executable_unconfirmed: false,
                direct_disposal_binding: None,
            })),
        };
        (state.clone(), AttemptCancelHandle(state))
    }

    pub fn identity(&self) -> AttemptCancelIdentity {
        self.identity
    }

    pub fn handle(&self) -> AttemptCancelHandle {
        AttemptCancelHandle(self.clone())
    }

    pub fn phase(&self) -> AttemptCancelPhase {
        self.inner
            .lock()
            .map(|x| x.phase)
            .unwrap_or(AttemptCancelPhase::RecoveryIndeterminate)
    }

    pub fn is_cancellation_requested(&self) -> bool {
        is_cancel_active(self.phase())
    }
}

impl AttemptCancelHandle {
    pub fn identity(&self) -> AttemptCancelIdentity {
        self.0.identity
    }

    pub fn request_cancel(&self) -> CancellationRequest {
        self.0.request_cancel()
    }

    pub fn phase(&self) -> AttemptCancelPhase {
        self.0.phase()
    }
}

fn terminal(x: AttemptCancelPhase) -> bool {
    matches!(
        x,
        AttemptCancelPhase::RecoveryCompleted
            | AttemptCancelPhase::RecoveryFailed
            | AttemptCancelPhase::RecoveryIndeterminate
            | AttemptCancelPhase::Committed
    )
}

fn is_cancel_active(x: AttemptCancelPhase) -> bool {
    matches!(
        x,
        AttemptCancelPhase::CancelRequested
            | AttemptCancelPhase::CancelAccepted
            | AttemptCancelPhase::RecoveryInFlight
    )
}

fn outcome_to_phase(outcome: RecoveryOutcome) -> AttemptCancelPhase {
    match outcome {
        RecoveryOutcome::Completed => AttemptCancelPhase::RecoveryCompleted,
        RecoveryOutcome::Failed => AttemptCancelPhase::RecoveryFailed,
        RecoveryOutcome::Indeterminate => AttemptCancelPhase::RecoveryIndeterminate,
    }
}

include!("attempt_cancel_ops.rs");
include!("attempt_cancel_lifecycle.rs");
include!("attempt_cancel_disposal.rs");
include!("attempt_cancel_arbiter.rs");
include!("attempt_cancel_registry.rs");

include!("attempt_cancel_owner.rs");

#[cfg(test)]
include!("attempt_cancel_tests.rs");
