#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileReservationOutcome {
    Reserved,
    Retained,
    Unavailable,
    Indeterminate,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProfileOperation {
    Reserve,
    Query,
}
pub struct AuthenticatedProfileRequest {
    binding: AttemptBinding,
    operation: ProfileOperation,
}
impl AuthenticatedProfileRequest {
    pub(crate) fn into_parts(self) -> (AttemptBinding, ProfileOperation) {
        (self.binding, self.operation)
    }
}
pub struct AuthenticatedProfileCaptureIntentRequest {
    binding: AttemptBinding,
}
impl AuthenticatedProfileCaptureIntentRequest {
    pub(crate) fn into_binding(self) -> AttemptBinding {
        self.binding
    }
}
#[derive(Debug)]
pub enum ProfileRollbackDisposalProof {
    PreCaptureUntainted {
        attempt_id: u64,
    },
    PostIntentNoCapture {
        proof: crate::NoExecutableCapturedProof,
    },
    InProcessDisposedBeforeTransfer {
        proof: crate::LocalExecutableDisposalProof,
    },
}
impl ProfileRollbackDisposalProof {
    pub fn pre_capture_untainted(identity: crate::AttemptCancelIdentity) -> Self {
        Self::PreCaptureUntainted {
            attempt_id: identity.attempt_id,
        }
    }
    pub(crate) fn attempt_id(&self) -> u64 {
        match self {
            Self::PreCaptureUntainted { attempt_id } => *attempt_id,
            Self::PostIntentNoCapture { proof } => proof.identity().attempt_id,
            Self::InProcessDisposedBeforeTransfer { proof } => proof.identity().attempt_id,
        }
    }
}
pub struct AuthenticatedProfileRollbackRequest {
    binding: AttemptBinding,
    proof: ProfileRollbackDisposalProof,
    ticket: Option<niralis_discovery::ProfileCaptureTicket>,
}
impl AuthenticatedProfileRollbackRequest {
    pub(crate) fn into_parts(
        self,
    ) -> (
        AttemptBinding,
        ProfileRollbackDisposalProof,
        Option<niralis_discovery::ProfileCaptureTicket>,
    ) {
        (self.binding, self.proof, self.ticket)
    }
}

#[derive(Debug)]
pub struct AuthenticatedProfileLaunchHandoff {
    binding: AttemptBinding,
    ticket: niralis_discovery::ProfileCaptureTicket,
}
impl AuthenticatedProfileLaunchHandoff {
    pub fn binding(&self) -> &AttemptBinding {
        &self.binding
    }
    pub(crate) fn into_parts(self) -> (AttemptBinding, niralis_discovery::ProfileCaptureTicket) {
        (self.binding, self.ticket)
    }
}

pub struct Candidate {
    child: Child,
    socket: UnixDatagram,
    binding: AttemptBinding,
    uid: u32,
    gid: u32,
    authority_requested: bool,
    capture_intent_requested: bool,
    rollback_requested: bool,
    handoff_requested: bool,
    pending_challenge: Option<[u8; 32]>,
}
impl Drop for Candidate {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

include!("profile_supervisor_candidate_bootstrap.rs");
include!("profile_supervisor_candidate_child.rs");
