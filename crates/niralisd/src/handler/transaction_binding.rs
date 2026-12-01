pub(super) fn bind_launch_for_attempt(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
    owner: Option<&niralis_session::AttemptCancelState>,
) -> Result<LaunchBinding, LaunchBindingError> {
    let owner = owner.ok_or(LaunchBindingError::TransactionNotActive)?;
    bind_launch_inner(table, binding, context, launch, Some(owner.identity()))
}

// Test-only compatibility for older contract fixtures that use synthetic context IDs.
#[cfg(test)]
pub(super) fn bind_launch(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
) -> Result<LaunchBinding, LaunchBindingError> {
    bind_launch_inner(table, binding, context, launch, None)
}

fn bind_launch_inner(
    table: &TransactionTable,
    binding: &niralis_session::LoginRequestBinding,
    context: &LaunchBindingContext,
    launch: &PreparedSessionLaunch,
    owner: Option<niralis_session::AttemptCancelIdentity>,
) -> Result<LaunchBinding, LaunchBindingError> {
    let launch_binding = LaunchBinding::from_prepared(binding, context, launch)?;
    let Ok(mut transactions) = table.lock() else {
        return Err(LaunchBindingError::TransactionNotActive);
    };
    if transactions
        .attempts
        .get(&key(binding))
        .is_none_or(|state| {
            state.ensure_pre_admission().is_err()
                || owner.is_some_and(|identity| {
                    identity != state.identity() || context.attempt_id != identity.attempt_id
                })
        })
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
