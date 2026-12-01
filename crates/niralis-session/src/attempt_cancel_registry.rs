use std::collections::HashMap;

use crate::{LoginRequestBinding, SessionError};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ActiveAttemptKey {
    connection_id: String,
    connection_epoch: u64,
    request_id: u64,
    seat: String,
}

impl From<&LoginRequestBinding> for ActiveAttemptKey {
    fn from(binding: &LoginRequestBinding) -> Self {
        Self {
            connection_id: binding.connection_id.clone(),
            connection_epoch: binding.connection_epoch,
            request_id: binding.request_id,
            seat: binding.seat.clone(),
        }
    }
}

#[derive(Debug)]
struct ActiveAttemptEntry {
    instance_id: u64,
    handle: AttemptCancelHandle,
}

#[derive(Debug, Default)]
pub(crate) struct ActiveAttemptRegistry {
    entries: Mutex<HashMap<ActiveAttemptKey, ActiveAttemptEntry>>,
}

pub(crate) struct ActiveAttemptRegistrationGuard {
    registry: Arc<ActiveAttemptRegistry>,
    key: Option<ActiveAttemptKey>,
    instance_id: u64,
}

impl ActiveAttemptRegistry {
    pub(crate) fn register(
        self: &Arc<Self>,
        binding: &LoginRequestBinding,
        handle: AttemptCancelHandle,
    ) -> Result<ActiveAttemptRegistrationGuard, SessionError> {
        if binding.connection_id.is_empty()
            || binding.connection_epoch == 0
            || binding.request_id == 0
            || binding.seat.is_empty()
        {
            return Err(SessionError::WorkerProtocolFailed);
        }
        let key = ActiveAttemptKey::from(binding);
        let instance_id = handle.identity().instance_id();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| SessionError::WorkerIoFailed)?;
        if entries.contains_key(&key) {
            return Err(SessionError::WorkerProtocolFailed);
        }
        entries.insert(key.clone(), ActiveAttemptEntry { instance_id, handle });
        Ok(ActiveAttemptRegistrationGuard {
            registry: Arc::clone(self),
            key: Some(key),
            instance_id,
        })
    }

    pub(crate) fn cancel(&self, binding: &LoginRequestBinding) -> CancellationRequest {
        let key = ActiveAttemptKey::from(binding);
        let handle = {
            let Ok(entries) = self.entries.lock() else {
                return CancellationRequest::RejectedTerminal;
            };
            entries.get(&key).map(|entry| entry.handle.clone())
        };
        match handle {
            Some(handle) => handle.request_cancel(),
            None => CancellationRequest::RejectedTerminal,
        }
    }
}

impl Drop for ActiveAttemptRegistrationGuard {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        if let Ok(mut entries) = self.registry.entries.lock() {
            if matches!(entries.get(&key), Some(entry) if entry.instance_id == self.instance_id) {
                entries.remove(&key);
            }
        }
    }
}
