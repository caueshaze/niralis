//! Integrated profile flow: child -> single arbiter -> capture intent ->
//! ticket-scoped resolution/capture -> proven disposal -> verified rollback.
//! Operational transfer and ACK remain closed in I1.C, so every path here ends
//! in rollback (seat freed only on a verified proof) or conservative retention.
use niralis_discovery::{LaunchModeSelector, PreparedLaunchPayload, SessionDirectory, UserDirectory};
use niralis_protocol::NiralisResponse;
use niralis_session::profile_supervisor_candidate::{ProfileReservationOutcome, ProfileRollbackDisposalProof};
use niralis_session::{AttemptCancelState, RecoveryOutcome};

use super::{session_unavailable, DaemonHandler, LoginBackend};

enum CaptureResult {
    NoCapture,
    Captured(std::os::fd::OwnedFd, [u8; 32]),
    Indeterminate,
}

pub(super) fn run_arbiter_profile<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    session: &str,
    mode: &LaunchModeSelector,
    state: &AttemptCancelState,
) -> NiralisResponse
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    let operation = niralis_session::next_cancel_operation_id();
    if state.begin_operation(operation).is_err() {
        return session_unavailable();
    }
    let retain = |state: &AttemptCancelState| {
        let _ = state.fail_operation_indeterminate(operation);
        session_unavailable()
    };
    let Some(request) = handler.profile_supervisor.request_authority() else {
        return retain(state);
    };
    let outcome = handler.login_backend.reserve_authenticated_profile(request);
    if !handler.profile_supervisor.complete_authority(outcome) || outcome != ProfileReservationOutcome::Reserved {
        return retain(state);
    }
    let finish = |released: bool, proof_request: Option<niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest>| {
        let released = released
            && proof_request.is_some_and(|request| handler.login_backend.rollback_authenticated_profile(request));
        let acknowledged = handler.profile_supervisor.complete_rollback(released);
        if released && acknowledged {
            let _ = state.complete_operation(operation, false);
            let _ = state.fail_without_cancel(RecoveryOutcome::Completed);
        } else if released {
            // Arbiter freed the seat but the child lost the reply: still not
            // a success claim for this attempt.
            let _ = state.complete_operation(operation, false);
            let _ = state.fail_without_cancel(RecoveryOutcome::Failed);
        } else {
            let _ = state.fail_operation_indeterminate(operation);
        }
        session_unavailable()
    };
    let identity = state.identity();
    let capture_allowed = handler.profile_supervisor.capture_enabled()
        && handler.session_directory.uses_bounded_profile_capture_limiter()
        && !state.is_cancellation_requested();
    if !capture_allowed {
        let request = handler
            .profile_supervisor
            .request_rollback(ProfileRollbackDisposalProof::pre_capture_untainted(identity), None);
        return finish(request.is_some(), request);
    }
    let Some(intent) = handler.profile_supervisor.request_capture_intent() else {
        return retain(state);
    };
    let ticket = handler.login_backend.authorize_authenticated_profile_capture(intent);
    if !handler.profile_supervisor.complete_capture_intent(ticket.is_some()) {
        return retain(state);
    }
    let Some(ticket) = ticket else {
        return retain(state);
    };
    let result = ticket.run_scoped(|| match handler.session_directory.resolve_session_launch(session, mode) {
        Ok(Some(resolved)) => match resolved.payload {
            PreparedLaunchPayload::TrustedProfile { prepared_launch, .. } => {
                match prepared_launch.capture_verified_executable() {
                    Ok(capability) => {
                        let digest = *capability.verity_digest();
                        CaptureResult::Captured(capability.into_file().into(), digest)
                    }
                    Err(niralis_discovery::verified_executable::VerifiedCaptureError::Rejected) => CaptureResult::NoCapture,
                    Err(niralis_discovery::verified_executable::VerifiedCaptureError::Indeterminate) => CaptureResult::Indeterminate,
                }
            }
            _ => CaptureResult::NoCapture,
        },
        Ok(None) | Err(_) => CaptureResult::NoCapture,
    });
    let proof = match result {
        CaptureResult::Indeterminate => return retain(state),
        CaptureResult::NoCapture => {
            let _ = state.complete_operation(operation, false);
            state
                .prove_no_captured_executable_for_rollback(identity)
                .map(|proof| ProfileRollbackDisposalProof::PostIntentNoCapture { proof })
        }
        CaptureResult::Captured(fd, digest) => {
            if state.complete_executable_capture(operation, fd, digest).is_err() {
                return retain(state);
            }
            let _ = state.complete_operation(operation, false);
            state
                .dispose_unsent_executable_for_rollback(identity)
                .map(|proof| ProfileRollbackDisposalProof::InProcessDisposedBeforeTransfer { proof })
        }
    };
    let Ok(proof) = proof else {
        return retain(state);
    };
    let request = handler.profile_supervisor.request_rollback(proof, Some(ticket));
    finish(request.is_some(), request)
}
