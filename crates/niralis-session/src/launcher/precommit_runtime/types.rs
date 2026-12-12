use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;

pub(crate) const PRECOMMIT_FORMAT_VERSION: u32 = 1;
pub(crate) const CAPABILITY_PRECOMMIT_FORMAT_VERSION: u32 = 2;
pub(crate) const PROFILE_REQUEST_FORMAT_VERSION: u32 = 3;
pub(crate) const CAPABILITY_DISPOSAL_FORMAT_VERSION: u32 = 4;
pub(crate) const MAX_PRECOMMIT_RECORD_BYTES: u64 = 32 * 1024;
pub(crate) const DEFAULT_PRECOMMIT_RUNTIME_DIR: &str = "/run/niralis-admission/records";
pub(crate) const DEFAULT_PRECOMMIT_RUNTIME_LOCK: &str = "/run/niralis-admission/admission.lock";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreCommitRuntimeRecord {
    pub(crate) format_version: u32,
    pub(crate) transaction_id: String,
    pub(crate) admission_attempt_id: u64,
    pub(crate) lifecycle_id: String,
    pub(crate) seat: String,
    pub(crate) seat_generation: u64,
    pub(crate) boot_id: String,
    pub(crate) stage: String,
    pub(crate) worker_pid: Option<u32>,
    pub(crate) worker_starttime: Option<u64>,
    pub(crate) worker_executable: Option<(u64, u64)>,
    pub(crate) channel_worker_id: Option<String>,
    pub(crate) sequence: u64,
    #[serde(default)]
    pub(crate) handoff_committed: bool,
    // Version 2 is intentionally rejected by older readers; it must never be
    // silently interpreted as an ordinary PID-only recovery record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) capability_attempt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) profile_request: Option<crate::profile_supervisor_candidate::AttemptBinding>,
    #[serde(default)]
    pub(crate) disposal_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disposal_request_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disposal_transfer: Option<CapabilityDisposalBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disposal_proof: Option<CapabilityDisposalEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapabilityDisposalBinding {
    binding: [u8; 32],
    verity_digest: [u8; 32],
    probe_pid: u32,
}

impl CapabilityDisposalBinding {
    pub(crate) fn from_owner(owner: &crate::i1c_owner::OwnedCapture, probe_pid: u32) -> Self {
        Self {
            binding: owner.binding(),
            verity_digest: owner.verity_digest(),
            probe_pid,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(binding: [u8; 32], verity_digest: [u8; 32], probe_pid: u32) -> Self {
        Self {
            binding,
            verity_digest,
            probe_pid,
        }
    }

    pub(crate) fn binding(&self) -> [u8; 32] {
        self.binding
    }
    pub(crate) fn verity_digest(&self) -> [u8; 32] {
        self.verity_digest
    }
    pub(crate) fn probe_pid(&self) -> u32 {
        self.probe_pid
    }
    pub(crate) fn matches(
        &self,
        binding: [u8; 32],
        verity_digest: [u8; 32],
        probe_pid: u32,
    ) -> bool {
        self.binding == binding
            && self.verity_digest == verity_digest
            && self.probe_pid == probe_pid
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapabilityDisposalEvidence {
    pub(crate) request_id: u64,
    pub(crate) attempt_id: u64,
    pub(crate) scope: crate::profile_supervisor_candidate::AttemptBinding,
    pub(crate) binding: [u8; 32],
    pub(crate) verity_digest: [u8; 32],
    pub(crate) probe_pid: u32,
    pub(crate) worker_pid: u32,
    pub(crate) worker_starttime: u64,
    pub(crate) worker_executable: (u64, u64),
    pub(crate) boot_id: String,
    pub(crate) local_reference_closed: bool,
    pub(crate) both_exclusive_endpoints_closed: bool,
    pub(crate) queued_references_discarded: bool,
    pub(crate) probe_and_carriers_terminated: bool,
    pub(crate) no_export_invariant_held: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreCommitRuntimeBinding {
    pub(super) authority: PreCommitRuntimeAuthority,
    pub(super) record: PreCommitRuntimeRecord,
}

impl PreCommitRuntimeBinding {
    pub(crate) fn lifecycle_id(&self) -> &str {
        &self.authority.lifecycle_id
    }

    pub(crate) fn capability_attempt(&self) -> bool {
        self.record.capability_attempt
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreCommitRuntimeAuthority {
    pub(super) lifecycle_id: String,
    pub(super) seat_generation: u64,
    pub(super) boot_id: String,
    pub(super) sequence: u64,
    pub(super) file: PreCommitRecordFileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreCommitRecordFileIdentity {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) links: u64,
}

#[derive(Debug)]
pub(crate) struct PreCommitRuntimeStore {
    pub(super) directory: PathBuf,
    pub(super) _directory_handle: File,
    pub(super) _lock: File,
    pub(super) records: BTreeMap<String, PreCommitRuntimeRecord>,
    pub(super) startup_quarantined: bool,
    pub(super) startup_failure: Option<PreCommitStartupFailure>,
    pub(super) startup_quarantined_seats: BTreeSet<String>,
    #[cfg(test)]
    pub(crate) fail_after_reserved_rename: bool,
    #[cfg(test)]
    pub(super) failpoint: Option<super::failpoint::PreCommitPersistenceFailpoint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerIdentityStatus {
    Absent,
    Exact,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreCommitStartupFailure {
    InvalidRecords,
    Infrastructure,
}
