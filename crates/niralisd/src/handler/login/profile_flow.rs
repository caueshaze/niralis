//! Integrated profile flow: child -> single arbiter -> capture intent ->
//! ticket-scoped resolution/capture -> proven disposal -> verified rollback.
//! The authenticated reservation and captured capability can reach the launcher
//! in isolated fixtures. Operational transfer and ACK remain closed in I1.C;
//! other paths end in verified rollback or conservative retention.
use niralis_discovery::{
    LaunchMode, LaunchModeSelector, PreparedLaunchPayload, SessionDirectory, UserDirectory,
};
use niralis_protocol::NiralisResponse;
use niralis_session::profile_supervisor_candidate::{
    ProfileReservationOutcome, ProfileRollbackDisposalProof,
};
use niralis_session::{AttemptCancelState, RecoveryOutcome};
use zeroize::Zeroizing;

use super::{session_unavailable, DaemonHandler, LoginBackend};

pub(super) struct ProfileRequest<'a> {
    pub(super) username: String,
    pub(super) password: Zeroizing<String>,
    pub(super) session: &'a str,
    pub(super) mode: &'a LaunchModeSelector,
    pub(super) binding: niralis_session::LoginRequestBinding,
    /// Seat generation observed before the arbiter reservation.
    pub(super) generation: u64,
    pub(super) supervisor_binding: niralis_session::profile_supervisor_candidate::AttemptBinding,
    pub(super) conversation: Option<std::sync::Arc<dyn niralis_session::PamConversationTransport>>,
}

enum CaptureResult {
    NoCapture,
    Captured(
        niralis_discovery::verified_executable::PreparedVerifiedExecutable,
        niralis_protocol::SessionInfo,
    ),
    OwnerSelection(
        Box<niralis_discovery::PreparedSessionLaunch>,
        niralis_protocol::SessionInfo,
    ),
    Indeterminate,
}

include!("profile_flow_transfer.rs");

pub(super) fn run_arbiter_profile<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    request: ProfileRequest<'_>,
    state: &AttemptCancelState,
) -> NiralisResponse
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    let operation = niralis_session::next_cancel_operation_id();
    let supervisor_binding = request.supervisor_binding.clone();
    if state.begin_operation(operation).is_err() {
        handler.profile_supervisor.finish_attempt(
            &supervisor_binding,
            crate::profile_supervisor::FinishOutcome::Failed,
        );
        return session_unavailable();
    }
    let retain = |state: &AttemptCancelState| {
        let _ = state.fail_operation_indeterminate(operation);
        handler.profile_supervisor.finish_attempt(
            &supervisor_binding,
            crate::profile_supervisor::FinishOutcome::Failed,
        );
        session_unavailable()
    };
    let (session, mode) = (request.session, request.mode);
    let Some(authority) = handler
        .profile_supervisor
        .request_authority(&request.supervisor_binding)
    else {
        return retain(state);
    };
    let outcome = handler
        .login_backend
        .reserve_authenticated_profile(authority);
    if !handler
        .profile_supervisor
        .complete_authority(&request.supervisor_binding, outcome)
        || outcome != ProfileReservationOutcome::Reserved
    {
        return retain(state);
    }
    let finish = |released: bool,
                  proof_request: Option<
        niralis_session::profile_supervisor_candidate::AuthenticatedProfileRollbackRequest,
    >| {
        let released = released
            && proof_request.is_some_and(|rollback| {
                handler
                    .login_backend
                    .rollback_authenticated_profile(rollback)
            });
        let acknowledged = handler
            .profile_supervisor
            .complete_rollback(&supervisor_binding, released);
        if released && acknowledged {
            let _ = state.complete_operation(operation, false);
            let cancelled = state.is_cancellation_requested();
            if state
                .finish_arbiter_rollback(cancelled, RecoveryOutcome::Completed)
                .is_err()
            {
                let _ = state.fail_without_cancel(RecoveryOutcome::Completed);
            }
        } else if released {
            // Arbiter freed the seat but the child lost the reply: still not
            // a success claim for this attempt.
            let _ = state.complete_operation(operation, false);
            let _ = state.finish_arbiter_rollback(false, RecoveryOutcome::Completed);
            let _ = state.fail_without_cancel(RecoveryOutcome::Failed);
        } else {
            let _ = state.fail_operation_indeterminate(operation);
        }
        handler.profile_supervisor.finish_attempt(
            &supervisor_binding,
            if released && acknowledged {
                crate::profile_supervisor::FinishOutcome::RolledBackReleased
            } else {
                crate::profile_supervisor::FinishOutcome::Failed
            },
        );
        session_unavailable()
    };
    let identity = state.identity();
    let capture_allowed = handler.profile_supervisor.capture_enabled()
        && handler
            .session_directory
            .uses_bounded_profile_capture_limiter()
        && !state.is_cancellation_requested();
    if !capture_allowed {
        let request = handler.profile_supervisor.request_rollback(
            &supervisor_binding,
            ProfileRollbackDisposalProof::pre_capture_untainted(identity),
            None,
        );
        return finish(request.is_some(), request);
    }
    let Some(intent) = handler
        .profile_supervisor
        .request_capture_intent(&supervisor_binding)
    else {
        return retain(state);
    };
    let ticket = handler
        .login_backend
        .authorize_authenticated_profile_capture(intent);
    if !handler
        .profile_supervisor
        .complete_capture_intent(&supervisor_binding, ticket.is_some())
    {
        return retain(state);
    }
    let Some(ticket) = ticket else {
        return retain(state);
    };
    let mut ticket = Some(ticket);
    let use_owner_transfer = handler.profile_supervisor.launch_transfer_enabled();
    let result = ticket.as_ref().expect("ticket").run_scoped(|| {
        match handler
            .session_directory
            .resolve_session_launch(session, mode)
        {
            Ok(Some(resolved)) => match resolved.payload {
                PreparedLaunchPayload::TrustedProfile {
                    prepared_launch,
                    session: session_info,
                } if use_owner_transfer => {
                    if prepared_launch.owner_recapture_request().is_ok() {
                        CaptureResult::OwnerSelection(Box::new(prepared_launch), session_info)
                    } else {
                        CaptureResult::NoCapture
                    }
                }
                PreparedLaunchPayload::TrustedProfile {
                    prepared_launch,
                    session: session_info,
                } => match prepared_launch.capture_verified_executable() {
                    Ok(capability) => CaptureResult::Captured(capability, session_info),
                    Err(niralis_discovery::verified_executable::VerifiedCaptureError::Rejected) => {
                        CaptureResult::NoCapture
                    }
                    Err(
                        niralis_discovery::verified_executable::VerifiedCaptureError::Indeterminate,
                    ) => CaptureResult::Indeterminate,
                },
                _ => CaptureResult::NoCapture,
            },
            Ok(None) | Err(_) => CaptureResult::NoCapture,
        }
    });
    let proof = match result {
        CaptureResult::Indeterminate => return retain(state),
        CaptureResult::NoCapture => {
            let _ = state.complete_operation(operation, false);
            state
                .prove_no_captured_executable_for_rollback(identity)
                .map(|proof| ProfileRollbackDisposalProof::PostIntentNoCapture { proof })
        }
        CaptureResult::OwnerSelection(selection, session_info) => {
            let selection = *selection;
            if state
                .complete_prepared_owner_selection(operation, selection.clone())
                .is_err()
            {
                return retain(state);
            }
            let owned = ticket.take().expect("ticket");
            match transfer_to_launcher(handler, request, state, session_info, selection, owned) {
                Transfer::Done(response) => return response,
                Transfer::Fallback(owned) => ticket = Some(owned),
            }
            state
                .prove_no_captured_executable_for_rollback(identity)
                .map(|proof| ProfileRollbackDisposalProof::PostIntentNoCapture { proof })
        }
        CaptureResult::Captured(capability, session_info) => {
            let selection = capability.selection().clone();
            if state
                .complete_prepared_executable_capture(operation, capability)
                .is_err()
            {
                return retain(state);
            }
            if handler.profile_supervisor.launch_transfer_enabled() {
                let owned = ticket.take().expect("ticket");
                match transfer_to_launcher(handler, request, state, session_info, selection, owned)
                {
                    Transfer::Done(response) => return response,
                    Transfer::Fallback(owned) => ticket = Some(owned),
                }
            }
            let _ = state.complete_operation(operation, false);
            state
                .dispose_unsent_executable_for_rollback(identity)
                .map(
                    |proof| ProfileRollbackDisposalProof::InProcessDisposedBeforeTransfer { proof },
                )
        }
    };
    let Ok(proof) = proof else {
        return retain(state);
    };
    let rollback_request =
        handler
            .profile_supervisor
            .request_rollback(&supervisor_binding, proof, ticket);
    finish(rollback_request.is_some(), rollback_request)
}
