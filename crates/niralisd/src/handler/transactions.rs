use std::collections::HashMap;
use std::sync::Mutex;

use niralis_discovery::{PreparedSessionLaunch, SessionDirectory, UserDirectory};
use niralis_protocol::NiralisResponse;

use super::launch_binding::{
    ConsumedLaunchBinding, LaunchBinding, LaunchBindingContext, LaunchBindingError,
};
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
    Consumed(Box<LaunchBinding>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TransactionState {
    PreCommit { launch: LaunchBindingSlot },
    Committed,
}

pub(super) type TransactionTable = Mutex<HashMap<TransactionKey, TransactionState>>;

pub(super) fn begin(table: &TransactionTable, binding: &niralis_session::LoginRequestBinding) {
    if let Ok(mut transactions) = table.lock() {
        transactions.insert(
            key(binding),
            TransactionState::PreCommit {
                launch: LaunchBindingSlot::Unbound,
            },
        );
    }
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

pub(super) fn consume_launch<D: SessionDirectory>(
    table: &TransactionTable,
    session_directory: &D,
    binding: &niralis_session::LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
) -> Result<ConsumedLaunchBinding, LaunchBindingError> {
    let _permit = session_directory
        .acquire_active_launch_permit(launch)
        .map_err(|_| LaunchBindingError::StaleAuthority)?;
    let expected = LaunchBinding::from_prepared(binding, context, launch)?;
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    let tx_key = key(binding);
    let stored = match transactions.get(&tx_key) {
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Bound(stored),
        }) => (**stored).clone(),
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound,
        }) => return Err(LaunchBindingError::UnboundTransaction),
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Consumed(_),
        }) => return Err(LaunchBindingError::DuplicateConsumption),
        Some(TransactionState::Committed) | None => {
            return Err(LaunchBindingError::TransactionNotActive);
        }
    };
    if stored.validate_contract().is_err() {
        transactions.remove(&tx_key);
        return Err(LaunchBindingError::InvalidContract);
    }
    if stored != expected {
        transactions.remove(&tx_key);
        return Err(LaunchBindingError::IdentityMismatch);
    }
    let Some(TransactionState::PreCommit { launch: slot }) = transactions.get_mut(&tx_key) else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    *slot = LaunchBindingSlot::Consumed(Box::new(stored.clone()));
    Ok(ConsumedLaunchBinding::from_binding(stored))
}

pub(super) fn finish(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    committed: bool,
) {
    if let Ok(mut transactions) = table.lock() {
        let key = key(binding);
        if committed {
            transactions.insert(key, TransactionState::Committed);
        } else {
            transactions.remove(&key);
        }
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
    if let Ok(mut transactions) = table.lock() {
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
        for binding in cancelled {
            let _ = handler.login_backend.cancel_login(&binding);
        }
        transactions.retain(|key, state| {
            !(key.connection_id == authority.connection_id().as_str()
                && key.epoch == authority.connection_epoch()
                && key.seat == authority.seat().as_str()
                && matches!(*state, TransactionState::PreCommit { .. }))
        });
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
