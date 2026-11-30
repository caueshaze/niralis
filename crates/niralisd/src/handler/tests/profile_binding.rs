use niralis_discovery::LaunchMode;

use super::profile_support::{binding, context, setup_profile_fixture};
use crate::handler::launch_binding::{LaunchBinding, LaunchBindingError};
use crate::handler::transactions::{self, TransactionTable};

#[test]
fn bind_consume_and_delivery_enforce_single_use_duplicate_and_resuscitation_rules() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(1);
    let ctx = context(&fx.public_id);

    assert_eq!(
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::TransactionNotActive
    );
    transactions::begin(&table, &req).unwrap();
    assert_eq!(
        transactions::begin(&table, &req).unwrap_err(),
        LaunchBindingError::DuplicateBinding
    );
    assert_eq!(
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::UnboundTransaction
    );
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    assert_eq!(
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::DuplicateBinding
    );
    let consumed =
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap();
    assert_eq!(consumed.mode(), LaunchMode::TrustedProfile);
    assert_eq!(
        transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::DuplicateConsumption
    );
    // Commit before backend handoff is forbidden and cleans up pre-commit state.
    assert!(!transactions::finish(&table, &req, true));

    let req_flow = binding(3);
    transactions::begin(&table, &req_flow).unwrap();
    transactions::bind_launch(&table, &req_flow, &ctx, &fx.prepared).unwrap();
    let consumed_flow =
        transactions::consume_launch(&table, &fx.catalog, &req_flow, &ctx, &fx.prepared).unwrap();
    consumed_flow
        .authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req_flow), &ctx)
        .unwrap();
    assert_eq!(
        consumed_flow
            .authorize_backend_handoff(&fx.prepared, ctx.attempt_id, Some(&req_flow), &ctx)
            .unwrap_err(),
        LaunchBindingError::DuplicateConsumption
    );
    consumed_flow
        .consume_for_exec_plan(&fx.prepared, ctx.attempt_id, Some(&req_flow), &ctx)
        .unwrap();
    assert_eq!(
        consumed_flow
            .consume_for_exec_plan(&fx.prepared, ctx.attempt_id, Some(&req_flow), &ctx)
            .unwrap_err(),
        LaunchBindingError::DuplicateConsumption
    );
    assert!(transactions::finish(&table, &req_flow, true));
    assert_eq!(
        transactions::begin(&table, &req_flow).unwrap_err(),
        LaunchBindingError::DuplicateBinding
    );
    assert!(!transactions::finish(&table, &req_flow, true));

    let req_cancelled = binding(4);
    transactions::begin(&table, &req_cancelled).unwrap();
    transactions::bind_launch(&table, &req_cancelled, &ctx, &fx.prepared).unwrap();
    let _c = transactions::consume_launch(&table, &fx.catalog, &req_cancelled, &ctx, &fx.prepared)
        .unwrap();
    transactions::finish(&table, &req_cancelled, false);
    assert!(!transactions::finish(&table, &req_cancelled, true));
    assert!(table
        .lock()
        .unwrap()
        .get(&transactions::key(&req_cancelled))
        .is_none());

    let req2 = binding(2);
    transactions::begin(&table, &req2).unwrap();
    transactions::bind_launch(&table, &req2, &ctx, &fx.prepared).unwrap();
    let replaced = fx.catalog.replace_authority(&fx.config).unwrap();
    assert_eq!(replaced.generation(), fx.catalog.generation());
    assert_ne!(replaced.authority_id(), fx.catalog.authority_id());
    assert_eq!(
        transactions::consume_launch(&table, &replaced, &req2, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::StaleAuthority
    );
    transactions::finish(&table, &req2, false);
}

#[test]
fn tamper_matrix_rejects_every_field_divergence_in_launch_binding() {
    let fx = setup_profile_fixture();
    let table = TransactionTable::new();
    let req = binding(1);
    let ctx = context(&fx.public_id);

    type TamperCase = (&'static str, LaunchBindingError, fn(&mut LaunchBinding));
    let cases: [TamperCase; 16] = [
        (
            "contract_version",
            LaunchBindingError::InvalidContract,
            |b| b.contract_version = 2,
        ),
        ("authority_id", LaunchBindingError::IdentityMismatch, |b| {
            b.authority_id ^= 1
        }),
        (
            "catalog_generation",
            LaunchBindingError::IdentityMismatch,
            |b| b.catalog_generation += 1,
        ),
        ("session_id", LaunchBindingError::IdentityMismatch, |b| {
            b.session_id ^= 1
        }),
        (
            "public_session_id",
            LaunchBindingError::IdentityMismatch,
            |b| b.public_session_id = "other".into(),
        ),
        (
            "desktop_entry_identity",
            LaunchBindingError::IdentityMismatch,
            |b| b.desktop_entry_identity.inode += 1,
        ),
        (
            "desktop_entry_digest",
            LaunchBindingError::IdentityMismatch,
            |b| b.desktop_entry_digest[0] ^= 1,
        ),
        ("profile_id", LaunchBindingError::IdentityMismatch, |b| {
            b.profile.as_mut().unwrap().profile_id = "other".into()
        }),
        (
            "profile_version",
            LaunchBindingError::InvalidContract,
            |b| b.profile.as_mut().unwrap().profile_version = 2,
        ),
        (
            "profile_identity",
            LaunchBindingError::IdentityMismatch,
            |b| b.profile.as_mut().unwrap().profile_identity.inode += 1,
        ),
        (
            "profile_digest",
            LaunchBindingError::IdentityMismatch,
            |b| b.profile.as_mut().unwrap().profile_digest[0] ^= 1,
        ),
        (
            "executable_identity",
            LaunchBindingError::IdentityMismatch,
            |b| {
                b.executable_identity.inode += 1;
                b.profile.as_mut().unwrap().executable_identity.inode += 1;
            },
        ),
        (
            "executable_digest",
            LaunchBindingError::IdentityMismatch,
            |b| {
                b.executable_identity.digest[0] ^= 1;
                let profile = b.profile.as_mut().unwrap();
                profile.executable_digest[0] ^= 1;
                profile.executable_identity.digest[0] ^= 1;
            },
        ),
        ("executable", LaunchBindingError::IdentityMismatch, |b| {
            b.executable = b"/bin/other".to_vec();
            b.profile.as_mut().unwrap().executable = b"/bin/other".to_vec();
        }),
        ("argv", LaunchBindingError::IdentityMismatch, |b| {
            b.argv.push(b"--extra".to_vec())
        }),
        ("attempt_id", LaunchBindingError::IdentityMismatch, |b| {
            b.attempt_id += 1
        }),
    ];

    for (name, expected_err, mutate) in cases {
        transactions::begin(&table, &req).unwrap();
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
        {
            let mut guard = table.lock().unwrap();
            let transactions::TransactionState::PreCommit {
                launch: transactions::LaunchBindingSlot::Bound(stored),
            } = guard.get_mut(&transactions::key(&req)).unwrap()
            else {
                panic!("expected bound slot");
            };
            mutate(stored);
        }
        assert_eq!(
            transactions::consume_launch(&table, &fx.catalog, &req, &ctx, &fx.prepared)
                .unwrap_err(),
            expected_err,
            "case {name}"
        );
        transactions::finish(&table, &req, false);
    }

    let mut none_seat_gen = ctx.clone();
    none_seat_gen.seat_generation = None;
    transactions::begin(&table, &req).unwrap();
    assert_eq!(
        transactions::bind_launch(&table, &req, &none_seat_gen, &fx.prepared).unwrap_err(),
        LaunchBindingError::InvalidContract
    );
    transactions::finish(&table, &req, false);

    let mut wrong_seat_gen = ctx.clone();
    wrong_seat_gen.seat_generation = Some(99);
    transactions::begin(&table, &req).unwrap();
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    assert_eq!(
        transactions::consume_launch(&table, &fx.catalog, &req, &wrong_seat_gen, &fx.prepared)
            .unwrap_err(),
        LaunchBindingError::IdentityMismatch
    );
    transactions::finish(&table, &req, false);

    let key_mutations: [fn(&mut niralis_session::LoginRequestBinding); 4] = [
        |r| r.connection_id = "conn-2".into(),
        |r| r.connection_epoch += 1,
        |r| r.request_id += 1,
        |r| r.seat = "seat1".into(),
    ];
    for mutate_key in key_mutations {
        let mut bad_req = req.clone();
        mutate_key(&mut bad_req);
        transactions::begin(&table, &req).unwrap();
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
        assert_eq!(
            transactions::consume_launch(&table, &fx.catalog, &bad_req, &ctx, &fx.prepared)
                .unwrap_err(),
            LaunchBindingError::TransactionNotActive
        );
        transactions::finish(&table, &req, false);
    }
}
