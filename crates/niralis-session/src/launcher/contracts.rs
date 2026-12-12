use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::process::ExitStatus;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tempfile::{Builder, TempDir};
use tracing::debug;

use crate::{
    types::RuntimeSessionId, worker_attempt::WorkerAttempt, write_control_request, SessionError,
    SessionLauncher, SessionRequest, StartedSession, WorkerControlRequest, WorkerEnvelope,
    WorkerRequest, WorkerResponse, WorkerSecret,
};

#[derive(Debug, Default)]
struct LegacyProfileAdmissionGate { sealed: bool, ever_started: bool }
impl LegacyProfileAdmissionGate {
    fn seal(&mut self) -> bool {
        if self.ever_started { return false; }
        self.sealed = true; true
    }
    fn begin(&mut self) -> bool {
        if self.sealed { return false; }
        self.ever_started = true; true
    }
}

#[derive(Debug, Clone)]
pub struct WorkerSessionLauncher {
    worker_path: PathBuf,
    session_child_path: PathBuf,
    session_probe_path: PathBuf,
    capability_owner_path: PathBuf,
    timeout: Duration,
    worker_environment: Vec<(String, String)>,
    supervisor: Arc<WorkerSupervisor>,
    release_verifier: Arc<dyn crate::PayloadScopeReleaseVerifier>,
    active_attempts: Arc<crate::attempt_cancel::ActiveAttemptRegistry>,
    legacy_profile_gate: Arc<Mutex<LegacyProfileAdmissionGate>>,
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    test_cancel_hooks: Arc<LauncherCancelTestHooks>,
    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    fixture_supervisor_transport: bool,
    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    fixture_inherited_supervisor_control: bool,
    #[cfg(any(
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    fixture_recovery_provider: Option<Arc<SupervisorFixtureRecoveryProvider>>,
    #[cfg(any(
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    fixture_recovery_directory: Option<Arc<TempDir>>,
    #[cfg(feature = "supervisor-test-fixtures")]
    fixture_allow_direct_probe_capability: bool,
}

#[derive(Debug)]
enum WorkerSupervisorMessage {
    ObserveSeat { seat: String, result: mpsc::Sender<crate::SeatObservation> },
    StartupCaptureState { result: mpsc::Sender<niralis_discovery::ProfileCaptureStartupState> },
    ReserveProfile {
        binding: crate::profile_supervisor_candidate::AttemptBinding,
        result: mpsc::Sender<crate::profile_supervisor_candidate::ProfileReservationOutcome>,
    },
    QueryProfile {
        binding: crate::profile_supervisor_candidate::AttemptBinding,
        result: mpsc::Sender<crate::profile_supervisor_candidate::ProfileReservationOutcome>,
    },
    AuthorizeProfileCapture {
        binding: crate::profile_supervisor_candidate::AttemptBinding,
        result: mpsc::Sender<Result<niralis_discovery::ProfileCaptureTicket, SessionError>>,
    },
    ClaimProfileReservation {
        handoff: crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
        result: mpsc::Sender<
            Result<supervisor_loop::ReservationTransfer, supervisor_loop::ReserveFailure>,
        >,
    },
    RollbackProfile {
        binding: crate::profile_supervisor_candidate::AttemptBinding,
        proof: crate::profile_supervisor_candidate::ProfileRollbackDisposalProof,
        ticket: Option<niralis_discovery::ProfileCaptureTicket>,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    ReserveSeat {
        capability_attempt: bool,
        seat: String,
        lifecycle_id: String,
        result: mpsc::Sender<
            Result<supervisor_loop::ReservationTransfer, supervisor_loop::ReserveFailure>,
        >,
    },
    SeatGeneration {
        seat: String,
        result: mpsc::Sender<Option<u64>>,
    },
    CancelAdmission {
        lease: supervisor_loop::admission::AdmissionRollbackLease,
    },
    // Consumed by cancel_admission_sync; full attempt wiring belongs to P2.
    #[allow(dead_code)]
    CancelAdmissionSync {
        lease: supervisor_loop::admission::AdmissionRollbackLease,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    BeginPending {
        lease: supervisor_loop::admission::AdmissionLease,
        worker_pid: u32,
        launcher_pid: u32,
        session: StartedSession,
        child: Arc<Mutex<Child>>,
        result: mpsc::Sender<
            Result<supervisor_loop::PendingTransfer, (SessionError, crate::RecoveryOutcome)>,
        >,
    },
    RecordPreparedScope {
        seat: String,
        worker_id: String,
        worker_pid: u32,
        session_pid: u32,
        identity: crate::PayloadScopeIdentity,
        registration_nonce: String,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    RevalidatePreparedScope {
        seat: String, worker_id: String, worker_pid: u32, session_pid: u32, attempt_id: u64,
        identity: crate::PayloadScopeIdentity, registration_nonce: String,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    MarkPayloadRegistered {
        seat: String,
        worker_id: String,
        worker_pid: u32,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    BeginRelease {
        request: ReleaseRequest,
        result: mpsc::Sender<Result<ReleaseToken, SessionError>>,
    },
    CompleteRelease {
        token: ReleaseToken,
        verification: crate::ScopeReleaseVerification,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    #[cfg(test)]
    AbortPendingTracked {
        lease: supervisor_loop::admission::PendingLifecycleLease,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    QueryPendingCleanup {
        identity: supervisor_loop::admission::PendingCleanupIdentity,
        resume: bool,
        result: mpsc::Sender<Option<Result<(), SessionError>>>,
    },
    AbortPending {
        lease: supervisor_loop::admission::PendingLifecycleLease,
        expected_clean: bool,
        worker_exit_status: Option<ExitStatus>,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    Register {
        capability_unconfirmed: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_drop_reply: bool,
        #[cfg(feature = "supervisor-test-fixtures")]
        fixture_mismatch_registration: bool,
        admission_transaction: Box<login_transaction::PendingLaunchTransaction>,
        runtime_id: RuntimeSessionId,
        supervisor_channel: UnixStream,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_supervisor_transport: Option<worker_attempt::FixtureSupervisorTransportHandle>,
        #[cfg(any(
            test,
            feature = "integration-test-control",
            feature = "supervisor-test-fixtures"
        ))]
        fixture_inherited_supervisor_control: bool,
        session: StartedSession,
        session_pid: u32,
        session_pgid: u32,
        worker_id: String,
        logind_session_id: crate::LogindSessionId,
        payload_scope: crate::PayloadScopeIdentity,
        registration_nonce: String,
        control_path: PathBuf,
        control_dir: TempDir,
        control_sender: mpsc::Sender<WorkerSupervisorMessage>,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    TerminalVtIntent {
        seat: String,
        worker_id: String,
        worker_pid: u32,
        registration_nonce: String,
        identity: crate::PayloadScopeIdentity,
        result: mpsc::Sender<Result<u64, SessionError>>,
    },
    TerminalVtResult {
        seat: String,
        worker_id: String,
        worker_pid: u32,
        registration_nonce: String,
        attempt_id: u64,
        result: crate::TerminalVtCleanupResult,
        acknowledged: mpsc::Sender<Result<(), SessionError>>,
    },
    RecoveryAdmin {
        request: crate::RecoveryAdminRequest,
        result: mpsc::Sender<Result<crate::RecoveryAdminResponse, SessionError>>,
    },
    Terminate {
        session: StartedSession,
        runtime_id: Option<RuntimeSessionId>,
        result: mpsc::Sender<Result<(), SessionError>>,
    },
    Shutdown,
}

include!("contracts_p2.rs");
