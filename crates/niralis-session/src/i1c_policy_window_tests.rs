use super::*;
#[test]
fn change_and_restore_poison_the_entire_window() {
    let mut words = [1u32, 4, 1, 7, 1];
    let mut guard = std::mem::ManuallyDrop::new(EffectivePolicyWindow {
        page: words.as_mut_ptr().cast(),
        initial: Status {
            sequence: 4,
            enforcing: 1,
            policyload: 7,
            deny_unknown: 1,
        },
        failed: false,
        opened: std::time::Instant::now(),
    });
    assert!(guard.check().is_ok());
    words[1] = 8; // permissive then enforcing again, same policy bytes.
    assert!(guard.check().is_err());
    words[1] = 4;
    assert!(guard.check().is_err());
    assert_eq!(words[1], 4);
}
#[test]
fn rejects_odd_unknown_permissive_and_reloaded_snapshots() {
    for words in [
        [1, 5, 1, 7, 1],
        [2, 4, 1, 7, 1],
        [1, 4, 0, 7, 1],
        [1, 4, 1, 8, 1],
        [1, 4, 1, 7, 0],
    ] {
        let mut words = words;
        let mut guard = std::mem::ManuallyDrop::new(EffectivePolicyWindow {
            page: words.as_mut_ptr().cast(),
            initial: Status {
                sequence: 4,
                enforcing: 1,
                policyload: 7,
                deny_unknown: 1,
            },
            failed: false,
            opened: std::time::Instant::now(),
        });
        assert!(guard.check().is_err());
    }
}

fn synthetic_image(config: u32, payload: &[u8]) -> Vec<u8> {
    let mut image = Vec::new();
    image.extend_from_slice(&0xf97c_ff8cu32.to_le_bytes());
    image.extend_from_slice(&8u32.to_le_bytes());
    image.extend_from_slice(b"SE Linux");
    for word in [35u32, config, 8, 9] {
        image.extend_from_slice(&word.to_le_bytes());
    }
    image.extend_from_slice(payload);
    image
}

#[test]
fn binding_accepts_permuted_kernel_payload_with_matching_header() {
    // Kernel readback re-serializes entry order; only the header and
    // the installed-file digest bind it to the reviewed candidate.
    let file = synthetic_image(1, &[1, 2, 3, 4, 5, 6]);
    let kernel = synthetic_image(1, &[6, 5, 4, 3, 2, 1]);
    let expected = format!("{:x}", Sha256::digest(&file));
    assert!(verify_effective_binding(&kernel, &file, &expected));
    assert_eq!(
        parse_policy_image_header(&kernel),
        Some(PolicyImageHeader {
            version: 35,
            config: 1,
            sym_num: 8,
            ocon_num: 9,
        })
    );
    assert_eq!(
        installed_policy_path(35),
        "/etc/selinux/targeted/policy/policy.35"
    );
}

#[test]
fn binding_rejects_allow_unknown_header_and_wrong_file_digest() {
    let file = synthetic_image(1, &[1, 2, 3]);
    let expected = format!("{:x}", Sha256::digest(&file));
    // ALLOW_UNKNOWN config (1|4) in the kernel image must not pass
    // against a DENY_UNKNOWN candidate header.
    let allow_unknown_kernel = synthetic_image(5, &[1, 2, 3]);
    assert!(!verify_effective_binding(
        &allow_unknown_kernel,
        &file,
        &expected
    ));
    assert!(!verify_effective_binding(&file, &file, &"0".repeat(64)));
    let mut tampered = file.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(!verify_effective_binding(&file, &tampered, &expected));
}

#[test]
fn header_parser_rejects_bad_magic_and_truncation() {
    assert!(parse_policy_image_header(&[]).is_none());
    assert!(parse_policy_image_header(&[0u8; 36]).is_none());
    let mut bad_magic = synthetic_image(1, &[1]);
    bad_magic[0] ^= 1;
    assert!(parse_policy_image_header(&bad_magic).is_none());
    let truncated = synthetic_image(1, &[1]);
    assert!(parse_policy_image_header(&truncated[..20]).is_none());
}
