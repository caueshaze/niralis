mod attempt_cancel;
pub mod capability_transport;
pub mod confirmation_pipe;
pub mod i1c_owner;
pub mod i1c_policy_window;

mod error;
#[cfg(test)]
mod exec_plan_contract_tests;
#[cfg(test)]
mod exec_plan_worker_contract_tests;
mod launcher;
mod mock;
mod pam_conversation;
#[cfg(test)]
mod pam_conversation_races;
#[cfg(test)]
mod pam_conversation_tests;
#[cfg(test)]
mod pam_race_matrix_tests;
#[cfg(test)]
mod pam_required_tests;
#[cfg(test)]
mod pam_wire_tests;
mod protocol;
mod recovery_admin;
mod scope_release;
mod seat_observation;
mod secret;
#[cfg(test)]
mod tests;
mod types;
pub use seat_observation::{SeatObservation, SeatObservationIdentity};
mod worker_attempt;
mod worker_io;

pub use attempt_cancel::{
    next_cancel_operation_id, AttemptCancelError, AttemptCancelHandle, AttemptCancelIdentity,
    AttemptCancelPhase, AttemptCancelState, CancellationRequest, LocalExecutableDisposalProof,
    NoExecutableCapturedProof, RecoveryOutcome,
};
pub use error::SessionError;
#[cfg(feature = "supervisor-test-fixtures")]
pub use launcher::PersistentSupervisorFixtureOptions;
#[cfg(any(
    feature = "integration-test-control",
    feature = "supervisor-test-fixtures"
))]
pub use launcher::SupervisorFixtureBoundaryMode;
#[cfg(feature = "supervisor-test-fixtures")]
pub use launcher::SupervisorFixtureSnapshot;
pub use launcher::WorkerSessionLauncher;
#[cfg(feature = "supervisor-test-fixtures")]
pub use launcher::{
    PhysicalPreviousBootSmoke, PhysicalPreviousBootSmokeFailpoint, PhysicalPreviousBootSmokePaths,
};
pub use mock::MockSessionLauncher;
pub use pam_conversation::{
    AuthenticatedConversation, FailedConversation, PamConversationAuthority, PamConversationError,
    PamPrompt, PendingPamPrompt,
};
pub use protocol::{
    ControlTransactionIdentity, PayloadScopeIdentity, PayloadScopeRecoveryReason, ProbeRendezvous,
    SerializedFileIdentity, SessionExecPlan, SessionExecPlanMode, SessionExecPlanValidationError,
    SessionPlanDigestAlgorithm, TerminalVtCleanupResult, TrustedProfileExecContract,
    VtCleanupInspectionFailure, VtCleanupInspectionStage, VtCleanupSnapshot, VtModeSnapshot,
    VtTargetStateSnapshot, WorkerControlRequest, WorkerEnvelope, WorkerErrorCode,
    WorkerPamSessionRequest, WorkerRequest, WorkerResponse, WorkerSessionFailureCode,
    WorkerTransactionIdentity, FIXTURE_SUPERVISOR_READ_FD_ENV, FIXTURE_SUPERVISOR_TRANSPORT_ENV,
    FIXTURE_SUPERVISOR_WRITE_FD_ENV, MAX_WORKER_CONTROL_MESSAGE_BYTES, MAX_WORKER_MESSAGE_BYTES,
    SESSION_EXEC_PLAN_CONTRACT_VERSION, TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
    WORKER_CONTROL_PROTOCOL_VERSION, WORKER_PROTOCOL_VERSION, WORKER_SUPERVISOR_FD_ENV,
    WORKER_TRANSACTION_STAGE_RESERVED,
};
pub use recovery_admin::*;
pub use scope_release::{
    PayloadScopeReleaseVerifier, ScopeReleaseVerification, SystemdPayloadScopeReleaseVerifier,
};
pub use secret::{LoginSecret, WorkerSecret};
#[cfg(any(test, feature = "integration-test-control"))]
pub use types::RuntimeSessionId;
pub use types::{
    LoginBackendFactory, LoginRequestBinding, LoginStartError, LoginStartOutcome, LogindSessionId,
    SessionLauncher, SessionRequest, StartedSession, UnauthenticatedLoginRequest,
    UnboundLoginBackend,
};
pub use worker_io::{read_control_request, read_envelope, write_control_request, write_envelope};

pub trait PamConversationTransport: Send + Sync {
    fn round_trip(
        &self,
        prompt: niralis_protocol::PamPromptEnvelope,
    ) -> Result<niralis_protocol::PamPromptResponseEnvelope, SessionError>;

    /// Non-blocking signal that must unblock any in-flight `round_trip`.
    /// Blocking transports must override this; the launcher joins the prompt
    /// thread after cancellation or timeout before completing recovery.
    fn cancel(&self) {}
}

pub mod profile_supervisor_candidate;
