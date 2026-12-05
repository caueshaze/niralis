struct WorkerSupervisor {
    sender: mpsc::Sender<WorkerSupervisorMessage>,
    join: Mutex<Option<JoinHandle<()>>>,
    retained_capability_cleanup: Mutex<Vec<RetainedCapabilityCleanup>>,
    unresolved_cleanup: Mutex<Vec<supervisor_loop::admission::PendingCleanupIdentity>>,
    #[cfg(test)]
    unsent_cleanup_authorities: Mutex<Vec<supervisor_loop::admission::PendingLifecycleLease>>,
}

impl std::fmt::Debug for WorkerSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSupervisor").finish_non_exhaustive()
    }
}

struct RetainedCapabilityCleanup {
    _transaction: login_transaction::PendingLaunchTransaction,
    _worker: crate::worker_attempt::RetainedCapabilityWorker,
    _cancel: crate::AttemptCancelState,
}

struct SupervisedWorker {
    admission: supervisor_loop::admission::RunningSeatReceipt,
    record: SupervisorSessionRecoveryRecord,
    child: Arc<Mutex<Child>>,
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
    registration_nonce: String,
    control_path: PathBuf,
    _control_dir: TempDir,
    terminal_vt_reported_busy: bool,
    terminal_vt_prepared: bool,
}

struct PendingWorkerLifecycle {
    capability_attempt: bool,
    record: SupervisorSessionRecoveryRecord,
    child: Arc<Mutex<Child>>,
    release: PendingReleaseState,
    generation: u64,
    terminal_before_started: bool,
}

#[derive(Debug)]
enum PendingReleaseState {
    NotRequested,
    Requested { nonce: String },
    RecoveryRequired(crate::PayloadScopeRecoveryReason),
}

#[derive(Debug, Clone)]
struct ReleaseRequest {
    seat: String,
    worker_id: String,
    worker_pid: u32,
    registration_nonce: String,
    release_nonce: String,
    identity: crate::PayloadScopeIdentity,
}

#[derive(Debug, Clone)]
struct ReleaseToken {
    seat: String,
    worker_id: String,
    worker_pid: u32,
    registration_nonce: String,
    release_nonce: String,
    identity: crate::PayloadScopeIdentity,
    generation: u64,
}

#[derive(Debug)]
enum PendingLaunchPhase {
    Spawned,
    Preparing,
    ScopeRegistered {
        identity: crate::PayloadScopeIdentity,
        registration_nonce: String,
    },
}

include!("contracts/guards.rs");
