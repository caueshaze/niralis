#[cfg(feature = "worker-test-fixtures")]
mod full_worker_fixture;
mod identity;
mod isolation;
mod logind;
mod payload_scope;
mod privilege_drop;
mod runtime;
#[cfg(test)]
mod runtime_tests;
mod selinux;
mod session_child;
mod session_environment;
mod smoke;
mod termination;
mod user_bus;
mod vt;

#[cfg(feature = "worker-test-fixtures")]
pub use full_worker_fixture::{emit_fixture_event, run_full_worker_fixture};
pub use identity::{
    GroupResolutionError, IdentityError, NssSupplementaryGroupsResolver, NssUnixIdentityResolver,
    ResolvedUnixCredentials, SupplementaryGroupsResolver, UnixIdentity, UnixIdentityResolver,
};
pub use isolation::{
    validate_isolation_proof, CapabilityState, FdSanitizationError, InheritedFdSanitizer,
    IsolationPolicyError, LinuxInheritedFdSanitizer, LinuxPostDropAuditor, PostDropAuditError,
    PostDropAuditor, PostDropCapabilitySanitizationError, PostDropIsolationProof,
};
pub use logind::{
    LogindError, LogindSessionId, LogindSessionIdentity, LogindSessionResolver, SdLoginResolver,
};
pub use payload_scope::{
    AuthoritativePayloadScope, PayloadScopeError, PayloadScopeManager, SystemdPayloadScopeManager,
};
pub use privilege_drop::{
    AppliedCredentials, LibcPrivilegeDropper, PrivilegeDropError, PrivilegeDropTarget,
    PrivilegeDropper,
};
pub use runtime::{
    diagnose_inherited_supervisor_channel, probe_af_unix_environment_support, run_worker_process,
    run_worker_process_with_signals, take_inherited_supervisor_channel, AfUnixEnvironmentProbe,
    InheritedSupervisorChannelError, LinuxRuntimeDirValidator, RuntimeDirValidationError,
    RuntimeDirValidator, StubRuntimeDirValidator, WorkerAuthenticatorFactory,
};
#[cfg(feature = "worker-test-fixtures")]
pub use runtime::{
    take_fixture_supervisor_transport_for_test, take_inherited_supervisor_channel_for_test,
    FixtureSupervisorTransport,
};
pub use selinux::{
    enter_profile_possession_domain, verify_profile_probe_exec_context, LinuxSelinuxContextManager,
    PamSelinuxExecContext, PreparedSelinuxExec, SelinuxContextManager, SelinuxError,
};
pub use session_child::{
    FinalExecFailure, PendingExecHandoff, ProcessSessionChildRunner,
    ProcessSessionChildRunnerFactory, SessionChildCommit, SessionChildCredentialProof,
    SessionChildEnvelope, SessionChildError, SessionChildErrorCode, SessionChildExpectation,
    SessionChildIsolationProof, SessionChildReport, SessionChildResponse, SessionChildRunner,
    SessionChildRunnerFactory, SessionChildRuntimeContext, SessionChildTerminalContext,
    SessionChildTerminalProof, SessionChildUnixCredentials, SessionChildUnixPath,
    SessionProbeCapabilityConfirmation, SessionProbeHandoff, SessionProcessIdentityProof,
    SessionRuntimeEnvironmentProof, SESSION_CHILD_PROTOCOL_VERSION, SESSION_EXEC_PROBE_VERSION,
};
pub use session_environment::{SessionEnvironment, SessionEnvironmentError};
pub use smoke::{authorize_real_graphical_smoke, RealGraphicalSmokeGuardError};
pub use termination::WorkerSignalFd;
pub use termination::{
    BoundaryEmptyProof, BoundaryTerminalObservation, EscalationEligibility, ForcedTerminationError,
    ForcedTerminationOutcome, ForcedTerminationStage, GracefulFinalizationDecision,
    GracefulTerminationError, GracefulTerminationOutcome, LeaderExit, RecoveryReason,
    TerminationCause, WorkerTerminationSignal,
};
pub use user_bus::{prove_user_bus, UserBusError};
pub use vt::{
    LinuxVirtualTerminalAllocator, OwnedVirtualTerminal, SeatVtAuthority, VirtualTerminalAllocator,
    VirtualTerminalError, VirtualTerminalGuard, VirtualTerminalLease,
};

pub fn run_session_child() -> i32 {
    session_child::run_child_process()
}
