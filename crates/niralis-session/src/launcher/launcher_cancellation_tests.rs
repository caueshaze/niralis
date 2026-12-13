#[cfg(test)]
mod launcher_cancellation_tests {
    use std::fs::{self, File};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    use niralis_protocol::{PamPromptEnvelope, PamPromptResponseEnvelope, SessionInfo, SessionKind};

    use super::*;
    use crate::{
        AttemptCancelIdentity, AttemptCancelPhase, AttemptCancelState, CancellationRequest,
        LoginBackendFactory, LoginRequestBinding, LoginSecret, MockSessionLauncher,
        PamConversationTransport, RecoveryOutcome, SessionError, SessionExecPlan, SessionLauncher,
        StartedSession, UnauthenticatedLoginRequest, UnboundLoginBackend,
    };

    include!("launcher_cancel_fixture.rs");
    include!("launcher_cancel_unit_tests.rs");
    include!("launcher_cancel_flow_reserve_pam_tests.rs");
    include!("launcher_cancel_flow_commit_tests.rs");
    include!("launcher_cancel_reserve_error_tests.rs");
    include!("launcher_decomp_pending_tests.rs");
    include!("launcher_decomp_flow_tests.rs");
}
