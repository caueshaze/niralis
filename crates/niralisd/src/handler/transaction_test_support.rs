pub(super) fn finish(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    committed: bool,
) -> bool {
    let Ok(mut transactions) = table.lock() else {
        return false;
    };
    let key = key(binding);
    if transactions.attempts.get(&key).is_some_and(|state| {
        state.is_cancellation_requested()
            || state.phase() == niralis_session::AttemptCancelPhase::RecoveryCompleted
    }) {
        transactions.remove(&key);
        return false;
    }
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
