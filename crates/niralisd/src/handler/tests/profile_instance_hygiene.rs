use super::profile_support::{binding, context, setup_profile_fixture};
use crate::handler::launch_binding::LaunchBindingError;
use crate::handler::transactions::{self, TransactionTable};

#[test]
fn stale_consumption_cannot_remove_reused_transaction_instance() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(901);
    let ctx = context(&fx.public_id);
    let first = transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let stale =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();
    assert!(!transactions::finish_attempt(&table, &req, &first, false));
    let second = transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let current =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();
    assert_eq!(
        stale.authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req), &ctx),
        Err(LaunchBindingError::IdentityMismatch)
    );
    current
        .authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req), &ctx)
        .expect("stale token must not remove current owner");
    current
        .consume_for_exec_plan(&fx.prepared, ctx.attempt_id, Some(&req), &ctx)
        .unwrap();
    assert!(!transactions::finish_attempt(&table, &req, &first, false));
    assert_eq!(
        transactions::attempt(&table, &req).unwrap().identity(),
        second.identity()
    );
}

#[test]
fn stale_context_cannot_remove_a_new_bound_transaction() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(902);
    let ctx = context(&fx.public_id);
    transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let mut stale = context(&fx.public_id);
    stale.attempt_id += 1;
    assert_eq!(
        transactions::consume_launch(&table, &fx.catalog, &req, &stale, &fx.prepared).unwrap_err(),
        LaunchBindingError::IdentityMismatch
    );
    transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared)
        .expect("current binding must survive stale context");
}

#[test]
fn failed_handoff_claim_is_terminal_without_publishing_delivery() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(903);
    let ctx = context(&fx.public_id);
    let owner = transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    let token =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();
    let mut wrong = ctx.clone();
    wrong.attempt_id += 1;
    assert_eq!(
        token.authorize_backend_handoff(&fx.prepared, wrong.attempt_id, Some(&req), &wrong),
        Err(LaunchBindingError::IdentityMismatch)
    );
    assert_eq!(
        token.authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req), &ctx),
        Err(LaunchBindingError::DuplicateConsumption)
    );
    assert!(!transactions::finish_attempt(&table, &req, &owner, true));
}

#[test]
fn stale_attempt_cannot_bind_reused_transaction_instance() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(904);
    let first = transactions::begin(&table, &req).unwrap();
    let mut stale = context(&fx.public_id);
    stale.attempt_id = first.identity().attempt_id;
    assert!(!transactions::finish_attempt(&table, &req, &first, false));
    let second = transactions::begin(&table, &req).unwrap();
    let mut current = context(&fx.public_id);
    current.attempt_id = second.identity().attempt_id;
    assert_eq!(
        transactions::bind_launch_for_attempt(&table, &req, &stale, &fx.prepared, Some(&first)),
        Err(LaunchBindingError::TransactionNotActive)
    );
    transactions::bind_launch_for_attempt(&table, &req, &current, &fx.prepared, Some(&second))
        .unwrap();
}
