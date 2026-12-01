use super::*;

fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut b = 2u32.to_le_bytes().to_vec();
    for &(tag, perm, id) in entries {
        b.extend(tag.to_le_bytes());
        b.extend(perm.to_le_bytes());
        b.extend(id.to_le_bytes());
    }
    b
}

#[test]
fn acl_masks_named_writers_but_rejects_effective_write_and_bad_entries() {
    let x = u32::MAX;
    let mut entries = vec![(1, 7, x), (2, 6, 1000), (4, 4, x), (16, 4, x), (32, 4, x)];
    assert!(validate_acl(&acl(&entries)).is_ok());
    entries[3].1 = 6;
    assert!(validate_acl(&acl(&entries)).is_err());
    entries[3].1 = 4;
    entries.push((0xffff, 0, x));
    assert!(validate_acl(&acl(&entries)).is_err());
    assert!(validate_acl(&[2, 0, 0, 0, 0]).is_err());
    let mut groups = vec![(1, 7, x), (4, 6, x), (8, 6, 12345), (16, 4, x), (32, 4, x)];
    assert!(validate_acl(&acl(&groups)).is_ok());
    groups[3].1 = 6;
    assert!(validate_acl(&acl(&groups)).is_err());
    let mut unknown_version = acl(&groups);
    unknown_version[0] = 3;
    assert!(validate_acl(&unknown_version).is_err());
}

#[test]
fn acl_parser_isolates_effective_named_write_from_inode_mode_bits() {
    let x = u32::MAX;
    // This parser receives only the kernel ACL xattr, not st_mode. A named
    // writer with a writable mask must be rejected independently of mode.
    let effective_named_writer = acl(&[
        (0x01, 6, x),
        (0x02, 6, 65534),
        (0x04, 4, x),
        (0x10, 6, x),
        (0x20, 4, x),
    ]);
    assert!(validate_acl(&effective_named_writer).is_err());

    // POSIX ACL semantics mask the named entry's write bit here. This ACL is
    // accepted; its group mode projection is read-only, so it is not writable.
    let masked_named_writer = acl(&[
        (0x01, 6, x),
        (0x02, 6, 65534),
        (0x04, 4, x),
        (0x10, 4, x),
        (0x20, 4, x),
    ]);
    assert!(validate_acl(&masked_named_writer).is_ok());
}

#[test]
fn local_mount_inspection_is_available_or_rejects() {
    let file = File::open("/").unwrap();
    if let Ok(mount) = mount_id(&file) {
        assert_ne!(mount.id, 0);
    }
    assert!(mount_id(&File::open("/proc").unwrap()).is_err());
}

#[test]
fn kernel_acl_roundtrip_and_inspection_failure_are_fail_closed() {
    use std::os::fd::FromRawFd;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("file");
    std::fs::write(&path, b"x").unwrap();
    let file = File::open(&path).unwrap();
    let x = u32::MAX;
    let mut entries = vec![(1, 6, x), (2, 6, 12345), (4, 4, x), (16, 4, x), (32, 4, x)];
    let set = |entries: &[(u16, u16, u32)]| {
        let value = acl(entries);
        unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        }
    };
    assert_eq!(set(&entries), 0);
    assert!(acl_no_untrusted_write(&file).is_ok());
    entries[3].1 = 6;
    assert_eq!(set(&entries), 0);
    assert!(acl_no_untrusted_write(&file).is_err());
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(fd >= 0);
    let path_fd = unsafe { File::from_raw_fd(fd) };
    assert!(acl_no_untrusted_write(&path_fd).is_err());
}

#[test]
fn mount_parser_rejects_missing_identity_and_idmapping() {
    let mut raw = [0u64; 512];
    assert!(parse_mount(&raw).is_err());
    raw[0] = 72;
    raw[1] = MNT_BASIC;
    assert!(parse_mount(&raw).is_err());
    raw[5] = 91;
    raw[8] = MNT_IDMAP;
    assert!(parse_mount(&raw).is_err());
    raw[8] = 8;
    let mount = parse_mount(&raw).unwrap();
    assert_eq!(mount.id, 91);
    assert!(mount.noexec);
}
