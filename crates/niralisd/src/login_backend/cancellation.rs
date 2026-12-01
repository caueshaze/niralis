use super::{LoginAttempt, LoginBackendError};
use niralis_session::{AttemptCancelHandle, CancellationRequest, LoginRequestBinding};
use std::collections::HashMap;
use std::sync::Mutex;

type Key = (String, u64, u64, String);
fn key(b: &LoginRequestBinding) -> Key {
    (
        b.connection_id.clone(),
        b.connection_epoch,
        b.request_id,
        b.seat.clone(),
    )
}

#[derive(Default)]
pub(super) struct BackendAttempts(Mutex<HashMap<Key, AttemptCancelHandle>>);
pub(super) struct Registration<'a> {
    registry: &'a BackendAttempts,
    entry: Option<(Key, u64)>,
    preparing: Option<niralis_session::AttemptCancelState>,
}

impl BackendAttempts {
    pub(super) fn register(
        &self,
        attempt: &LoginAttempt,
    ) -> Result<Registration<'_>, LoginBackendError> {
        let mut guard = Registration {
            registry: self,
            entry: None,
            preparing: None,
        };
        if let Some(state) = &attempt.cancel {
            let binding = attempt
                .connection
                .as_ref()
                .ok_or(LoginBackendError::InfrastructureFailed)?;
            if binding.request_id != state.identity().request_id
                || attempt.attempt_id != state.identity().attempt_id
            {
                return Err(LoginBackendError::InfrastructureFailed);
            }
            if state.ensure_pre_admission().is_err() {
                return Err(
                    if state.phase() == niralis_session::AttemptCancelPhase::RecoveryCompleted {
                        LoginBackendError::Cancelled
                    } else {
                        LoginBackendError::InfrastructureFailed
                    },
                );
            }
            let mut entries = self
                .0
                .lock()
                .map_err(|_| LoginBackendError::InfrastructureFailed)?;
            let key = key(binding);
            if entries.contains_key(&key) {
                return Err(LoginBackendError::InfrastructureFailed);
            }
            entries.insert(key.clone(), state.handle());
            guard.entry = Some((key, state.identity().instance_id()));
            guard.preparing = Some(state.clone());
        }
        Ok(guard)
    }
    pub(super) fn cancel(&self, binding: &LoginRequestBinding) -> bool {
        let handle = self
            .0
            .lock()
            .ok()
            .and_then(|x| x.get(&key(binding)).cloned());
        matches!(
            handle.map(|x| x.request_cancel()),
            Some(CancellationRequest::Accepted | CancellationRequest::AlreadyRequested)
        )
    }
}
impl Registration<'_> {
    pub(super) fn handoff(&mut self) {
        self.preparing = None;
    }
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Some(state) = &self.preparing {
            // Plan construction has no admission/worker effects. The launcher
            // takes over this responsibility only at explicit handoff.
            let _ = state.fail_without_cancel(niralis_session::RecoveryOutcome::Completed);
        }
        if let Some((key, id)) = &self.entry {
            if let Ok(mut entries) = self.registry.0.lock() {
                if entries
                    .get(key)
                    .is_some_and(|x| x.identity().instance_id() == *id)
                {
                    entries.remove(key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use niralis_session::{AttemptCancelIdentity, AttemptCancelPhase, AttemptCancelState};
    fn attempt() -> LoginAttempt {
        let (state, _) = AttemptCancelState::new(AttemptCancelIdentity::new(1, 9).unwrap());
        LoginAttempt {
            cancel: Some(state),
            username: "test".into(),
            password: zeroize::Zeroizing::new("test".into()),
            session: niralis_protocol::SessionInfo {
                id: "niri".into(),
                name: "Niri".into(),
                kind: niralis_protocol::SessionKind::Wayland,
            },
            launch_mode: niralis_discovery::LaunchMode::Traditional,
            launch_spec: None,
            prepared_launch: None,
            consumed_binding: None,
            attempt_id: 9,
            seat_generation: Some(0),
            connection: Some(LoginRequestBinding {
                connection_id: "connection".into(),
                connection_epoch: 1,
                request_id: 1,
                seat: "seat0".into(),
            }),
            conversation: None,
        }
    }
    #[test]
    fn duplicate_registration_cannot_finalize_the_existing_owner() {
        let registry = BackendAttempts::default();
        let attempt = attempt();
        let state = attempt.cancel.as_ref().unwrap();
        let mut guard = registry.register(&attempt).unwrap();
        assert!(registry.register(&attempt).is_err());
        assert_eq!(state.phase(), AttemptCancelPhase::PreAdmission);
        guard.handoff();
        assert!(registry.cancel(attempt.connection.as_ref().unwrap()));
        drop(guard);
        assert_eq!(state.phase(), AttemptCancelPhase::CancelAccepted);
    }
    #[test]
    fn failed_plan_preparation_finalizes_only_the_registered_instance() {
        let registry = BackendAttempts::default();
        let attempt = attempt();
        let state = attempt.cancel.as_ref().unwrap();
        let guard = registry.register(&attempt).unwrap();
        assert!(registry.cancel(attempt.connection.as_ref().unwrap()));
        drop(guard);
        assert_eq!(state.phase(), AttemptCancelPhase::RecoveryCompleted);
        assert!(!registry.cancel(attempt.connection.as_ref().unwrap()));
    }
}
