use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use niralis_discovery::{LaunchMode, PreparedSessionLaunch, SessionDirectory};
use niralis_session::LoginRequestBinding;

use super::launch_binding::{
    ConsumedLaunchBinding, LaunchBinding, LaunchBindingContext, LaunchBindingError,
};
use super::transactions::{key, LaunchBindingSlot, TransactionState, TransactionTable};

static NEXT_CONSUMPTION_NONCE: AtomicU64 = AtomicU64::new(1);

fn next_consumption_nonce() -> u64 {
    let nonce = NEXT_CONSUMPTION_NONCE.fetch_add(1, Ordering::Relaxed);
    if nonce == 0 {
        NEXT_CONSUMPTION_NONCE.fetch_add(1, Ordering::Relaxed)
    } else {
        nonce
    }
}

impl ConsumedLaunchBinding {
    pub(crate) fn mode(&self) -> LaunchMode {
        self.binding.mode
    }

    pub(crate) fn authorize_backend_handoff(
        &self,
        launch: &PreparedSessionLaunch,
        attempt_id: u64,
        connection: Option<&LoginRequestBinding>,
        context: &LaunchBindingContext,
    ) -> Result<(), LaunchBindingError> {
        self.run_delivery_step(
            &self.handed_off,
            launch,
            attempt_id,
            connection,
            context,
            false,
        )
    }

    pub(crate) fn consume_for_exec_plan(
        &self,
        launch: &PreparedSessionLaunch,
        attempt_id: u64,
        connection: Option<&LoginRequestBinding>,
        context: &LaunchBindingContext,
    ) -> Result<(), LaunchBindingError> {
        self.run_delivery_step(
            &self.plan_extracted,
            launch,
            attempt_id,
            connection,
            context,
            true,
        )
    }

    fn run_delivery_step(
        &self,
        flag: &AtomicBool,
        launch: &PreparedSessionLaunch,
        attempt_id: u64,
        connection: Option<&LoginRequestBinding>,
        context: &LaunchBindingContext,
        extracting_plan: bool,
    ) -> Result<(), LaunchBindingError> {
        // Claim the one-shot attempt before validation. An error is terminal
        // for this capability; this bit never means delivery succeeded.
        if flag
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(LaunchBindingError::DuplicateConsumption);
        }
        let Some(connection) = connection else {
            return Err(LaunchBindingError::TransactionNotActive);
        };
        self.binding.validate_contract()?;
        if context.attempt_id != attempt_id
            || LaunchBinding::from_prepared(connection, context, launch)? != self.binding
        {
            return Err(LaunchBindingError::IdentityMismatch);
        }
        verify_and_transition_delivery(
            &self.transactions,
            launch,
            connection,
            &self.binding,
            self.consumption_nonce,
            extracting_plan,
        )
    }
}

pub(super) fn consume_launch<D: SessionDirectory>(
    table: &TransactionTable,
    session_directory: &D,
    binding: &LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
) -> Result<ConsumedLaunchBinding, LaunchBindingError> {
    // Lock order: ActiveCatalogAuthority -> TransactionTable.
    let _permit = session_directory
        .acquire_active_launch_permit(launch)
        .map_err(|_| LaunchBindingError::StaleAuthority)?;
    let expected = LaunchBinding::from_prepared(binding, context, launch)?;
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    if super::transactions::is_cancelled(&transactions, binding) {
        return Err(LaunchBindingError::TransactionNotActive);
    }
    let tx_key = key(binding);
    let stored = match transactions.get(&tx_key) {
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Bound(stored),
        }) => (**stored).clone(),
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound,
        }) => return Err(LaunchBindingError::UnboundTransaction),
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Consumed { .. } | LaunchBindingSlot::Delivered { .. },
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
        // This caller may belong to an older use of the same key.
        // Only the owning attempt may remove the current transaction.
        return Err(LaunchBindingError::IdentityMismatch);
    }
    let consumption_nonce = next_consumption_nonce();
    let Some(TransactionState::PreCommit { launch: slot }) = transactions.get_mut(&tx_key) else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    *slot = LaunchBindingSlot::Consumed {
        binding: Box::new(stored.clone()),
        consumption_nonce,
    };
    Ok(ConsumedLaunchBinding::from_binding(
        stored,
        consumption_nonce,
        table.clone(),
    ))
}

fn verify_and_transition_delivery(
    table: &TransactionTable,
    launch: &PreparedSessionLaunch,
    binding: &LoginRequestBinding,
    expected: &LaunchBinding,
    expected_nonce: u64,
    extracting_plan: bool,
) -> Result<(), LaunchBindingError> {
    // Lock order: ActiveCatalogAuthority -> TransactionTable.
    let _permit = launch
        .lock_active_authority()
        .map_err(|_| LaunchBindingError::StaleAuthority)?;
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    if super::transactions::is_cancelled(&transactions, binding) {
        return Err(LaunchBindingError::TransactionNotActive);
    }
    let tx_key = key(binding);
    let stored = match transactions.get(&tx_key) {
        Some(TransactionState::PreCommit {
            launch:
                LaunchBindingSlot::Consumed {
                    binding: stored,
                    consumption_nonce,
                },
        }) => {
            if *consumption_nonce != expected_nonce {
                // A stale token must never remove a newer transaction.
                return Err(LaunchBindingError::IdentityMismatch);
            }
            if **stored != *expected {
                transactions.remove(&tx_key);
                return Err(LaunchBindingError::IdentityMismatch);
            }
            (**stored).clone()
        }
        Some(TransactionState::PreCommit {
            launch:
                LaunchBindingSlot::Delivered {
                    binding: stored,
                    consumption_nonce,
                    plan_extracted,
                },
        }) => {
            if !extracting_plan || *plan_extracted {
                return Err(LaunchBindingError::DuplicateConsumption);
            }
            if *consumption_nonce != expected_nonce {
                // A stale token must never remove a newer transaction.
                return Err(LaunchBindingError::IdentityMismatch);
            }
            if **stored != *expected {
                transactions.remove(&tx_key);
                return Err(LaunchBindingError::IdentityMismatch);
            }
            (**stored).clone()
        }
        Some(TransactionState::PreCommit {
            launch: LaunchBindingSlot::Unbound | LaunchBindingSlot::Bound(_),
        }) => return Err(LaunchBindingError::UnboundTransaction),
        Some(TransactionState::Committed) | None => {
            return Err(LaunchBindingError::TransactionNotActive);
        }
    };
    if stored.validate_contract().is_err() {
        transactions.remove(&tx_key);
        return Err(LaunchBindingError::InvalidContract);
    }
    let Some(TransactionState::PreCommit { launch: slot }) = transactions.get_mut(&tx_key) else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    *slot = LaunchBindingSlot::Delivered {
        binding: Box::new(stored),
        consumption_nonce: expected_nonce,
        plan_extracted: extracting_plan,
    };
    Ok(())
}
