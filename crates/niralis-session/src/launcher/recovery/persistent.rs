use super::*;
use serde::{Deserialize, Serialize};

pub(crate) const RECOVERY_FORMAT_VERSION: u32 = 4;
pub(crate) const MAX_RECOVERY_RECORD_BYTES: u64 = 128 * 1024;
pub(crate) const MAX_RECOVERY_RECORDS: usize = 64;
pub(crate) const DEFAULT_RECOVERY_DIR: &str = "/var/lib/niralis/recovery";
pub(crate) const DEFAULT_RECOVERY_LOCK: &str = "/run/niralis-admission/recovery.lock";

/// Facts persisted for diagnosis and a future SameBoot revalidation.  This is
/// deliberately not a runtime capability: deserializing it grants no VT I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableTtyIdentity {
    pub(crate) sysfs_path: String,
    pub(crate) major: u32,
    pub(crate) minor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableVtEndpoint {
    pub(crate) number: u32,
    pub(crate) tty: DurableTtyIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableVtContext {
    pub(crate) schema_version: u32,
    pub(crate) boot_id: String,
    pub(crate) seat: String,
    pub(crate) seat_generation: u64,
    pub(crate) lifecycle_id: String,
    pub(crate) logind_owner: String,
    pub(crate) target: DurableVtEndpoint,
    pub(crate) previous: DurableVtEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableNonVtContext {
    pub(crate) schema_version: u32,
    pub(crate) boot_id: String,
    pub(crate) seat: String,
    pub(crate) seat_generation: u64,
    pub(crate) lifecycle_id: String,
    pub(crate) logind_owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum DurableConsoleIdentity {
    VtBacked(DurableVtContext),
    NonVt(DurableNonVtContext),
    #[default]
    LegacyInsufficientConsoleIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryBootRelation {
    SameBoot,
    PreviousBoot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DurableOperationState {
    #[default]
    NotStarted,
    IntentPersisted {
        attempt_id: u64,
    },
    Confirmed {
        attempt_id: u64,
    },
    Failed {
        attempt_id: u64,
        failure_class: i32,
    },
    Indeterminate {
        attempt_id: u64,
        stage: u8,
    },
}

/// Persisted VT finalization distinguishes a historical successful ioctl from
/// the conservative policy that closes/restores resources but retains the
/// kernel console structure. The `Confirmed` variant remains for old records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DurableVtFinalizationState {
    #[default]
    NotStarted,
    IntentPersisted {
        attempt_id: u64,
    },
    Confirmed {
        attempt_id: u64,
    },
    Retained {
        attempt_id: u64,
    },
    Failed {
        attempt_id: u64,
        failure_class: i32,
    },
    Indeterminate {
        attempt_id: u64,
        stage: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableOperationLedger {
    pub(crate) payload_kill: DurableOperationState,
    pub(crate) supervisor_unref: DurableOperationState,
    pub(crate) logind_termination: DurableOperationState,
    pub(crate) selinux_restore: DurableOperationState,
    pub(crate) vt_activation: DurableOperationState,
    #[serde(default)]
    pub(crate) vt_cleanup_prepare: DurableOperationState,
    pub(crate) vt_disallocate: DurableVtFinalizationState,
    pub(crate) runtime_release: DurableOperationState,
    pub(crate) record_resolution: DurableOperationState,
}

impl Default for DurableOperationLedger {
    fn default() -> Self {
        let state = DurableOperationState::NotStarted;
        Self {
            payload_kill: state,
            supervisor_unref: state,
            logind_termination: state,
            selinux_restore: state,
            vt_activation: state,
            vt_cleanup_prepare: state,
            vt_disallocate: DurableVtFinalizationState::NotStarted,
            runtime_release: state,
            record_resolution: state,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistentRecoveryRecord {
    pub(crate) format_version: u32,
    pub(crate) lifecycle_id: String,
    pub(crate) sequence: u64,
    pub(crate) created_at_unix: u64,
    pub(crate) created_boot_id: String,
    pub(crate) last_updated_boot_id: String,
    pub(crate) state: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) username: String,
    pub(crate) session_name: String,
    pub(crate) seat: String,
    #[serde(default)]
    pub(crate) seat_generation: u64,
    pub(crate) worker_pid: u32,
    pub(crate) launcher_pid: u32,
    #[serde(default)]
    pub(crate) launcher_starttime: Option<u64>,
    #[serde(default)]
    pub(crate) launcher_executable: Option<(u64, u64)>,
    pub(crate) worker_starttime: Option<u64>,
    pub(crate) worker_executable: Option<(u64, u64)>,
    pub(crate) worker_cgroup: Option<String>,
    pub(crate) leader_pid: Option<u32>,
    pub(crate) leader_starttime: Option<u64>,
    pub(crate) leader_executable: Option<(u64, u64)>,
    pub(crate) payload_unit: Option<String>,
    pub(crate) transient: Option<bool>,
    pub(crate) invocation_id: Option<String>,
    pub(crate) object_path: Option<String>,
    pub(crate) control_group: Option<String>,
    pub(crate) slice: Option<String>,
    pub(crate) logind_session_id: Option<String>,
    pub(crate) logind_object_path: Option<String>,
    /// Missing from v1/v2 records.  Those records stay parseable but cannot
    /// become an effectful console authority.
    #[serde(default)]
    pub(crate) console_identity: DurableConsoleIdentity,
    #[serde(default)]
    pub(crate) target_vt: Option<u32>,
    pub(crate) previous_vt: Option<u32>,
    pub(crate) pam_status: String,
    pub(crate) operation_ledger: DurableOperationLedger,
    pub(crate) quarantine_reason: Option<String>,
    #[serde(default)]
    pub(crate) vt_cleanup_snapshot: Option<crate::VtCleanupSnapshot>,
    #[serde(default)]
    pub(crate) vt_busy_provenance: Option<crate::VtBusyProvenance>,
    #[serde(default)]
    pub(crate) vt_recovery_attempts: Vec<crate::VtRecoveryAttempt>,
}

#[path = "persistent_record.rs"]
mod persistent_record;

#[path = "persistent_identity.rs"]
mod persistent_identity;
pub(crate) use persistent_identity::current_boot_id;
use persistent_identity::{
    current_unix_time, durable_console_identity, proc_cgroup, proc_executable, proc_starttime,
};

#[path = "persistent_storage.rs"]
mod persistent_storage;
pub(crate) use persistent_storage::*;

#[cfg(test)]
#[path = "persistent_tests.rs"]
mod persistent_tests;
