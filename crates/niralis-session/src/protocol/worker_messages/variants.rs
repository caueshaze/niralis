#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPamSessionRequest {
    pub request: SessionRequest,
    pub connection: Option<crate::LoginRequestBinding>,
    pub launch_plan: Box<SessionExecPlan>,
    /// Selected by the launcher independently of serialized plan fields.
    pub expected_launch_mode: SessionExecPlanMode,
    pub pam_service: String,
    pub password: WorkerSecret,
    pub session_child_path: Box<PathBuf>,
    pub session_probe_path: Box<PathBuf>,
    pub control_path: Box<PathBuf>,
    pub worker_id: String,
    pub launcher_pid: u32,
    pub transaction: Box<WorkerTransactionIdentity>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerRequest {
    PrepareSession { request: SessionRequest },
    PamSession(WorkerPamSessionRequest),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerControlRequest {
    PamPrompt {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        prompt: niralis_protocol::PamPromptEnvelope,
    },
    PamPromptResponse {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        response: niralis_protocol::PamPromptResponseEnvelope,
    },
    Authenticate {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        secret: WorkerSecret,
    },
    PayloadScopeRegistered {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
    },
    PayloadScopeReleaseRequested {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        release_nonce: String,
        scope_identity: PayloadScopeIdentity,
        local_cleanup_succeeded: bool,
    },
    PayloadScopeReleased {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        release_nonce: String,
    },
    PayloadScopeRecoveryRequired {
        transaction: ControlTransactionIdentity,
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        release_nonce: String,
        reason: PayloadScopeRecoveryReason,
    },
    Terminate {
        worker_id: String,
        expected_worker_pid: u32,
        expected_session_pid: u32,
        expected_session_pgid: u32,
    },
    TerminalVtCleanupIntent {
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        scope_identity: PayloadScopeIdentity,
    },
    TerminalVtCleanupIntentAcknowledged {
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        attempt_id: u64,
    },
    TerminalVtCleanupResult {
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        attempt_id: u64,
        result: TerminalVtCleanupResult,
    },
    TerminalVtCleanupResultAcknowledged {
        worker_id: String,
        expected_worker_pid: u32,
        registration_nonce: String,
        attempt_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalVtCleanupResult {
    Released,
    VtDisallocateBusy,
    Prepared { snapshot: VtCleanupSnapshot },
}

/// Read-only kernel VT state captured after the worker restored the previous
/// VT and closed its target-terminal descriptor.  The snapshot deliberately
/// uses only the already-open `/dev/tty0` control descriptor: reopening the
/// target tty here would perturb the refcount being diagnosed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtCleanupSnapshot {
    pub target_vt: u32,
    pub previous_vt: u32,
    pub before_close: VtTargetStateSnapshot,
    pub target_closed_at_boottime_ns: u64,
    pub captured_at_boottime_ns: u64,
    pub active_vt: u32,
    pub state_mask: u16,
    pub target_is_foreground: bool,
    pub target_in_use: Option<bool>,
    pub inspection_failures: Vec<VtCleanupInspectionFailure>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtTargetStateSnapshot {
    pub captured_at_boottime_ns: u64,
    pub vt_mode: Option<VtModeSnapshot>,
    pub kd_mode: Option<i32>,
    pub session_id: Option<i32>,
    pub foreground_pgid: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtModeSnapshot {
    pub mode: i8,
    pub waitv: i8,
    pub relsig: i16,
    pub acqsig: i16,
    pub frsig: i16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtCleanupInspectionFailure {
    pub stage: VtCleanupInspectionStage,
    pub errno: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VtCleanupInspectionStage {
    VtGetMode,
    KdGetMode,
    SessionId,
    ForegroundPgid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerResponse {
    PamPrompt {
        worker_id: String,
        expected_worker_pid: u32,
        transaction: WorkerTransactionIdentity,
        prompt: niralis_protocol::PamPromptEnvelope,
    },
    Preparing {
        worker_id: String,
        transaction: WorkerTransactionIdentity,
    },
    PayloadScopePrepared {
        worker_id: String,
        transaction: WorkerTransactionIdentity,
        expected_worker_pid: u32,
        session_pid: u32,
        registration_nonce: String,
        scope_identity: PayloadScopeIdentity,
    },
    PayloadScopeReleaseReady {
        worker_id: String,
    },
    Started {
        session: StartedSession,
        session_pid: u32,
        session_pgid: u32,
        fixture_version: u32,
        worker_id: String,
        logind_session_id: LogindSessionId,
        transaction: WorkerTransactionIdentity,
    },
    Ready {
        session: StartedSession,
    },
    AuthenticationFailed,
    SessionFailed {
        code: WorkerSessionFailureCode,
    },
    Rejected {
        code: WorkerErrorCode,
    },
}
