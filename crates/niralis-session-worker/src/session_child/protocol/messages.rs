#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionChildEnvelope<T> {
    pub version: u32,
    pub message: T,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionChildCommit {
    /// Probe may establish its private channel; not authorization to exec.
    PrepareCapability,
    Exec,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalExecFailure {
    pub stage: String,
    pub errno: i32,
}

/// Private, post-drop handoff from the session child to the trusted exec probe.
/// This never crosses the worker/child JSON protocol: it is serialized into a
/// sealed anonymous file descriptor immediately before execing the probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProbeHandoff {
    /// A measured fs-verity digest, distinct from the content SHA-256.
    /// No serialized integer is authority to access an executable descriptor.
    #[serde(default)]
    pub expected_verity: Option<[u8; 32]>,
    /// Out-of-band direct channel binding; it never grants access by itself.
    #[serde(default)]
    pub capability_binding: Option<[u8; 32]>,
    #[serde(default)]
    pub capability_launcher_pid: Option<u32>,
    /// Abstract AF_UNIX address, bound by the launcher; this is not authority.
    #[serde(default)]
    pub capability_address: Option<String>,
    pub exec_plan: SessionExecPlan,
    pub environment: crate::SessionEnvironment,
    pub selinux_exec_context: Option<PamSelinuxExecContext>,
}

/// Second probe phase, emitted only after the received FD was verity-measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProbeCapabilityConfirmation {
    pub version: u32,
    pub binding: [u8; 32],
    pub verity_measure: [u8; 32],
    pub probe_pid: u32,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionChildRequest {
    ApplyCredentials {
        canonical_username: String,
        session_id: String,
        credentials: SessionChildUnixCredentials,
        runtime: SessionChildRuntimeContext,
        #[serde(default)]
        terminal: Option<SessionChildTerminalContext>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionChildResponse {
    Ready {
        canonical_username: String,
        session_id: String,
        child_pid: u32,
        applied_credentials: SessionChildUnixCredentials,
        credential_proof: SessionChildCredentialProof,
        isolation_proof: Box<SessionChildIsolationProof>,
        process_identity: SessionProcessIdentityProof,
        runtime_environment: Box<SessionRuntimeEnvironmentProof>,
        exec_probe_version: u32,
        #[serde(default)]
        terminal_proof: Box<Option<SessionChildTerminalProof>>,
    },
    Rejected {
        code: SessionChildErrorCode,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionChildErrorCode {
    UnsupportedVersion,
    InvalidRequest,
    RootUidDisallowed,
    PrivilegeDropFailed,
    CredentialMismatch,
    FdSanitizationFailed,
    IsolationAuditFailed,
    IsolationPolicyFailed,
    InvalidRuntimeContext,
    HomeDirectoryUnavailable,
    SessionBoundaryFailed,
    TerminalProofFailed,
    ExecFailed,
    RuntimeProbeFailed,
    CommitTimeout,
    CommitRejected,
    FinalExecFailed,
    InternalError,
}
