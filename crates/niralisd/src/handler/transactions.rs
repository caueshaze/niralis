use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use niralis_discovery::PreparedSessionLaunch;
use niralis_protocol::NiralisResponse;

use super::launch_binding::{LaunchBinding, LaunchBindingContext, LaunchBindingError};
pub(super) use super::transaction_delivery::consume_launch;
use crate::connection::GreeterConnectionAuthority;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct TransactionKey {
    pub(super) connection_id: String,
    pub(super) epoch: u64,
    pub(super) request_id: u64,
    pub(super) seat: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LaunchBindingSlot {
    Unbound,
    Bound(Box<LaunchBinding>),
    Consumed {
        binding: Box<LaunchBinding>,
        consumption_nonce: u64,
    },
    Delivered {
        binding: Box<LaunchBinding>,
        consumption_nonce: u64,
        plan_extracted: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TransactionState {
    PreCommit { launch: LaunchBindingSlot },
    Committed,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TransactionTable(Arc<Mutex<TransactionEntries>>);

#[derive(Debug, Default)]
pub(super) struct TransactionEntries {
    states: HashMap<TransactionKey, TransactionState>,
    attempts: HashMap<TransactionKey, niralis_session::AttemptCancelState>,
}
impl std::ops::Deref for TransactionEntries {
    type Target = HashMap<TransactionKey, TransactionState>;
    fn deref(&self) -> &Self::Target {
        &self.states
    }
}
impl std::ops::DerefMut for TransactionEntries {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.states
    }
}

impl TransactionTable {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn lock(&self) -> std::sync::LockResult<MutexGuard<'_, TransactionEntries>> {
        self.0.lock()
    }
}

pub(super) fn begin(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
) -> Result<niralis_session::AttemptCancelState, LaunchBindingError> {
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    let tx_key = key(binding);
    if transactions.contains_key(&tx_key) {
        return Err(LaunchBindingError::DuplicateBinding);
    }
    let identity = niralis_session::AttemptCancelIdentity::new(
        binding.request_id,
        crate::login_backend::next_login_attempt_id(),
    )
    .map_err(|_| LaunchBindingError::TransactionNotActive)?;
    let (cancel, _) = niralis_session::AttemptCancelState::new(identity);
    transactions.attempts.insert(tx_key.clone(), cancel.clone());
    transactions.insert(
        tx_key,
        TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound,
        },
    );
    Ok(cancel)
}

pub(super) fn bind_launch(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
) -> Result<LaunchBinding, LaunchBindingError> {
    let launch_binding = LaunchBinding::from_prepared(binding, context, launch)?;
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    if transactions
        .attempts
        .get(&key(binding))
        .is_none_or(|state| state.ensure_pre_admission().is_err())
    {
        return Err(LaunchBindingError::TransactionNotActive);
    }
    let Some(TransactionState::PreCommit { launch: slot }) = transactions.get_mut(&key(binding))
    else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    if !matches!(slot, LaunchBindingSlot::Unbound) {
        return Err(LaunchBindingError::DuplicateBinding);
    }
    *slot = LaunchBindingSlot::Bound(Box::new(launch_binding.clone()));
    Ok(launch_binding)
}

pub(super) fn attempt(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
) -> Option<niralis_session::AttemptCancelState> {
    table.lock().ok()?.attempts.get(&key(binding)).cloned()
}

pub(super) fn is_cancelled(
    entries: &TransactionEntries,
    binding: &niralis_session::LoginRequestBinding,
) -> bool {
    entries
        .attempts
        .get(&key(binding))
        .is_none_or(|state| state.ensure_pre_admission().is_err())
}

pub(super) fn finish_attempt(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    cancel: &niralis_session::AttemptCancelState,
    committed: bool,
) -> bool {
    let Ok(mut entries) = table.lock() else {
        return false;
    };
    let tx_key = key(binding);
    if entries.attempts.get(&tx_key).map(|x| x.identity()) != Some(cancel.identity()) {
        return false;
    }
    tracing::debug!(identity = ?cancel.identity(), phase = ?cancel.phase(), "login attempt finished");
    let committed = committed
        && matches!(
            entries.get(&tx_key),
            Some(TransactionState::PreCommit {
                launch: LaunchBindingSlot::Unbound | LaunchBindingSlot::Delivered { .. }
            })
        )
        && cancel.phase() == niralis_session::AttemptCancelPhase::Committed;
    // Launcher owns recovery. Never infer recovery completion from table removal.
    entries.attempts.remove(&tx_key);
    if committed {
        entries.insert(tx_key, TransactionState::Committed);
    } else {
        entries.remove(&tx_key);
    }
    committed
}

#[cfg(test)]
include!("transaction_test_support.rs");

pub(super) fn disconnect(table: &TransactionTable, authority: &GreeterConnectionAuthority) {
    let handles = table
        .lock()
        .ok()
        .map(|entries| {
            entries
                .attempts
                .iter()
                .filter(|(key, _)| {
                    key.connection_id == authority.connection_id().as_str()
                        && key.epoch == authority.connection_epoch()
                        && key.seat == authority.seat().as_str()
                })
                .map(|(_, state)| state.handle())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for handle in handles {
        let _ = handle.request_cancel();
    }
    // No table lock is held while abort hooks execute.
}

pub(super) fn cancel(
    table: &TransactionTable,
    authority: &GreeterConnectionAuthority,
    target_request_id: u64,
) -> NiralisResponse {
    let binding = niralis_session::LoginRequestBinding {
        connection_id: authority.connection_id().as_str().to_owned(),
        connection_epoch: authority.connection_epoch(),
        request_id: target_request_id,
        seat: authority.seat().as_str().to_owned(),
    };
    let state = attempt(table, &binding);
    let outcome = state.map(|state| state.handle().request_cancel());
    tracing::debug!(?outcome, target_request_id, "login cancellation requested");
    NiralisResponse::Error {
        message: match outcome {
            Some(
                niralis_session::CancellationRequest::Accepted
                | niralis_session::CancellationRequest::AlreadyRequested,
            ) => "login cancellation accepted",
            _ => "request is not cancellable",
        }
        .to_owned(),
    }
}

pub(super) fn key(binding: &niralis_session::LoginRequestBinding) -> TransactionKey {
    TransactionKey {
        connection_id: binding.connection_id.clone(),
        epoch: binding.connection_epoch,
        request_id: binding.request_id,
        seat: binding.seat.clone(),
    }
}
