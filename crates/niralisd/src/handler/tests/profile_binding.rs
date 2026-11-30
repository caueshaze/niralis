use std::collections::HashMap;
use std::sync::Mutex;

use niralis_discovery::LaunchMode;

use super::profile_support::{binding, context, setup_profile_fixture};
use crate::handler::launch_binding::{LaunchBinding, LaunchBindingError};
use crate::handler::transactions::{self, TransactionTable};

#[test]
fn bind_and_consume_reject_unbound_duplicate_committed_and_stale_authorities() {
    let fx = setup_profile_fixture();
    let table: TransactionTable = Mutex::new(HashMap::new());
    let req = binding(1);
    let ctx = context(&fx.public_id);

    assert_eq!(
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::TransactionNotActive
    );
    transactions::begin(&table, &req);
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
    transactions::finish(&table, &req, true);
    assert_eq!(
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::TransactionNotActive
    );

    let req2 = binding(2);
    transactions::begin(&table, &req2);
    transactions::bind_launch(&table, &req2, &ctx, &fx.prepared).unwrap();
    let replaced = fx.catalog.replace_authority(&fx.config).unwrap();
    assert_eq!(replaced.generation(), fx.catalog.generation());
    assert_ne!(replaced.authority_id(), fx.catalog.authority_id());
    assert_eq!(
        transactions::consume_launch(&table, &replaced, &req2, &ctx, &fx.prepared).unwrap_err(),
        LaunchBindingError::StaleAuthority
    );
}

#[test]
fn tamper_matrix_rejects_every_field_divergence_in_launch_binding() {
    let fx = setup_profile_fixture();
    let table: TransactionTable = Mutex::new(HashMap::new());
    let req = binding(1);
    let ctx = context(&fx.public_id);

    type TamperCase = (&'static str, LaunchBindingError, fn(&mut LaunchBinding));
    let cases: [TamperCase; 17] = [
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
        ("lifecycle_id", LaunchBindingError::IdentityMismatch, |b| {
            b.lifecycle_id = Some("other".into())
        }),
    ];

    for (name, expected_err, mutate) in cases {
        transactions::begin(&table, &req);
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
    }

    let mut wrong_seat_gen = ctx.clone();
    wrong_seat_gen.seat_generation = Some(99);
    transactions::begin(&table, &req);
    transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
    assert_eq!(
        transactions::consume_launch(&table, &fx.catalog, &req, &wrong_seat_gen, &fx.prepared)
            .unwrap_err(),
        LaunchBindingError::IdentityMismatch
    );

    for bad_req in [
        {
            let mut r = req.clone();
            r.connection_id = "conn-2".into();
            r
        },
        {
            let mut r = req.clone();
            r.connection_epoch += 1;
            r
        },
        {
            let mut r = req.clone();
            r.request_id += 1;
            r
        },
        {
            let mut r = req.clone();
            r.seat = "seat1".into();
            r
        },
    ] {
        transactions::begin(&table, &req);
        transactions::bind_launch(&table, &req, &ctx, &fx.prepared).unwrap();
        assert_eq!(
            transactions::consume_launch(&table, &fx.catalog, &bad_req, &ctx, &fx.prepared)
                .unwrap_err(),
            LaunchBindingError::TransactionNotActive
        );
    }
}
