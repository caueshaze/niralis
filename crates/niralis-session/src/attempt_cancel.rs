use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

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

#[derive(Debug)]
struct Inner {
    phase: AttemptCancelPhase,
    operation: Option<u64>,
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
            })),
        };
        (state.clone(), AttemptCancelHandle(state))
    }
    pub fn identity(&self) -> AttemptCancelIdentity {
        self.identity
    }
    pub fn phase(&self) -> AttemptCancelPhase {
        self.inner
            .lock()
            .map(|x| x.phase)
            .unwrap_or(AttemptCancelPhase::RecoveryIndeterminate)
    }
    pub fn authorize_commit(&self) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) || cancellation_in_progress(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::PreAdmission {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.phase = AttemptCancelPhase::Committed;
        Ok(())
    }
    pub fn begin_operation(&self, operation: u64) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if terminal(x.phase) {
            return Err(AttemptCancelError::Terminal);
        }
        if x.phase != AttemptCancelPhase::PreAdmission {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.operation = Some(operation);
        x.phase = AttemptCancelPhase::ReserveInFlight;
        Ok(())
    }
    pub fn complete_operation(
        &self,
        operation: u64,
        effect_created: bool,
    ) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation != Some(operation) {
            return Err(AttemptCancelError::IdentityMismatch);
        }
        x.operation = None;
        x.phase = if x.phase == AttemptCancelPhase::CancelAccepted {
            if effect_created {
                AttemptCancelPhase::RecoveryInFlight
            } else {
                AttemptCancelPhase::RecoveryCompleted
            }
        } else if effect_created {
            AttemptCancelPhase::AdmittingReserved
        } else {
            AttemptCancelPhase::PreAdmission
        };
        Ok(())
    }
    pub fn request_cancel(&self) -> CancellationRequest {
        let Ok(mut x) = self.inner.lock() else {
            return CancellationRequest::RejectedTerminal;
        };
        match x.phase {
            AttemptCancelPhase::Committed => CancellationRequest::RejectedCommitted,
            p if terminal(p) => CancellationRequest::RejectedTerminal,
            AttemptCancelPhase::CancelRequested
            | AttemptCancelPhase::CancelAccepted
            | AttemptCancelPhase::RecoveryInFlight => CancellationRequest::AlreadyRequested,
            _ => {
                x.phase = AttemptCancelPhase::CancelAccepted;
                CancellationRequest::Accepted
            }
        }
    }
    pub fn confirm_recovery(&self, outcome: RecoveryOutcome) -> Result<(), AttemptCancelError> {
        let mut x = self
            .inner
            .lock()
            .map_err(|_| AttemptCancelError::Terminal)?;
        if x.operation.is_some() {
            return Err(AttemptCancelError::InvalidTransition);
        }
        if !matches!(
            x.phase,
            AttemptCancelPhase::CancelAccepted | AttemptCancelPhase::RecoveryInFlight
        ) {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.phase = match outcome {
            RecoveryOutcome::Completed => AttemptCancelPhase::RecoveryCompleted,
            RecoveryOutcome::Failed => AttemptCancelPhase::RecoveryFailed,
            RecoveryOutcome::Indeterminate => AttemptCancelPhase::RecoveryIndeterminate,
        };
        Ok(())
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Completed,
    Failed,
    Indeterminate,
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
fn cancellation_in_progress(x: AttemptCancelPhase) -> bool {
    matches!(
        x,
        AttemptCancelPhase::CancelRequested
            | AttemptCancelPhase::CancelAccepted
            | AttemptCancelPhase::ReserveInFlight
            | AttemptCancelPhase::AdmittingReserved
            | AttemptCancelPhase::SpawnInFlight
            | AttemptCancelPhase::PayloadPreparationInFlight
            | AttemptCancelPhase::RecoveryInFlight
    )
}

#[cfg(test)]
include!("attempt_cancel_tests.rs");
