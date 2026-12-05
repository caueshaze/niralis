use niralis_discovery::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, SessionDirectory, UserDirectory,
};
use niralis_protocol::NiralisResponse;
use tracing::{debug, info};
use zeroize::Zeroizing;

mod profile_flow;
use super::rate_limit::{is_rate_limited, record_login_failure, reset_rate_limit};
use super::{DaemonHandler, LaunchBindingContext};
use crate::login_backend::{next_login_attempt_id, LoginAttempt, LoginBackend, LoginBackendError};

include!("login_p2.rs");
