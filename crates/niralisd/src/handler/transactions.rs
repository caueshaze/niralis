use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use niralis_discovery::{PreparedSessionLaunch, SessionDirectory, UserDirectory};
use niralis_protocol::NiralisResponse;

use super::launch_binding::{LaunchBinding, LaunchBindingContext, LaunchBindingError};
pub(super) use super::transaction_delivery::consume_launch;
use super::DaemonHandler;
use crate::connection::GreeterConnectionAuthority;
use crate::login_backend::LoginBackend;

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
pub(crate) struct TransactionTable(Arc<Mutex<HashMap<TransactionKey, TransactionState>>>);

impl TransactionTable {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }

    pub(super) fn lock(
        &self,
    ) -> std::sync::LockResult<MutexGuard<'_, HashMap<TransactionKey, TransactionState>>> {
        self.0.lock()
    }
}

pub(super) fn begin(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
) -> Result<(), LaunchBindingError> {
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    let tx_key = key(binding);
    if transactions.contains_key(&tx_key) {
        return Err(LaunchBindingError::DuplicateBinding);
    }
    transactions.insert(
        tx_key,
        TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound,
        },
    );
    Ok(())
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

pub(super) fn finish(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    committed: bool,
) -> bool {
    let Ok(mut transactions) = table.lock() else {
        return false;
    };
    let key = key(binding);
    if !committed {
        transactions.remove(&key);
        return false;
    }
    match transactions.get(&key) {
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound | LaunchBindingSlot::Delivered { .. },
        }) => {
            transactions.insert(key, TransactionState::Committed);
            true
        }
        Some(TransactionState::PreCommit { .. }) => {
            transactions.remove(&key);
            false
        }
        Some(TransactionState::Committed) | None => false,
    }
}

pub(super) fn disconnect<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    table: &TransactionTable,
    authority: &GreeterConnectionAuthority,
) where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    let cancelled = if let Ok(mut transactions) = table.lock() {
        let cancelled = transactions
            .iter()
            .filter(|(key, state)| {
                matches!(**state, TransactionState::PreCommit { .. })
                    && key.connection_id == authority.connection_id().as_str()
                    && key.epoch == authority.connection_epoch()
                    && key.seat == authority.seat().as_str()
            })
            .map(|(key, _)| niralis_session::LoginRequestBinding {
                connection_id: key.connection_id.clone(),
                connection_epoch: key.epoch,
                request_id: key.request_id,
                seat: key.seat.clone(),
            })
            .collect::<Vec<_>>();
        transactions.retain(|key, state| {
            !(key.connection_id == authority.connection_id().as_str()
                && key.epoch == authority.connection_epoch()
                && key.seat == authority.seat().as_str()
                && matches!(*state, TransactionState::PreCommit { .. }))
        });
        cancelled
    } else {
        Vec::new()
    };
    for binding in cancelled {
        let _ = handler.login_backend.cancel_login(&binding);
    }
}

pub(super) fn cancel<L, U, D>(
    handler: &DaemonHandler<L, U, D>,
    table: &TransactionTable,
    authority: &GreeterConnectionAuthority,
    target_request_id: u64,
) -> NiralisResponse
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    let binding = niralis_session::LoginRequestBinding {
        connection_id: authority.connection_id().as_str().to_owned(),
        connection_epoch: authority.connection_epoch(),
        request_id: target_request_id,
        seat: authority.seat().as_str().to_owned(),
    };
    let removed = table
        .lock()
        .ok()
        .map(|mut transactions| {
            matches!(
                transactions.remove(&key(&binding)),
                Some(TransactionState::PreCommit { .. })
            )
        })
        .unwrap_or(false);
    if removed {
        let _ = handler.login_backend.cancel_login(&binding);
        NiralisResponse::Error {
            message: "login cancelled".to_owned(),
        }
    } else {
        NiralisResponse::Error {
            message: "request is not cancellable".to_owned(),
        }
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
