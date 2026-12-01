use super::*;

pub(super) fn read_inner(
    path: &Path,
    capture: impl Fn(&Path, usize, bool, std::time::Instant) -> Result<CapturedFile, DiscoveryError>,
    deadline: std::time::Instant,
) -> Result<TrustedSessionProfile, DiscoveryError> {
    let raw = capture(path, 65536, false, deadline)?;
    let doc: ProfileDocument =
        serde_json::from_slice(&raw.bytes).map_err(|_| DiscoveryError::InvalidLaunchSpec)?;
    if doc.version != 1
        || !is_valid_profile_id(&doc.id)
        || !doc.executable.is_absolute()
        || doc.argv.is_empty()
        || doc.argv.len() > 64
        || doc
            .argv
            .iter()
            .any(|a| a.is_empty() || a.len() > 4096 || a.as_bytes().contains(&0))
        || doc.argv.iter().map(|a| a.len() + 1).sum::<usize>() > 16384
        || doc.argv[0] != doc.executable.to_string_lossy()
    {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let exe = capture(&doc.executable, 256 * 1024 * 1024, true, deadline)?;
    if exe.bytes.is_empty() {
        return Err(DiscoveryError::InvalidLaunchSpec);
    }
    let profile_digest = digest(&raw.bytes, DigestDomain::Profile);
    let executable_digest = digest(&exe.bytes, DigestDomain::Executable);
    if !raw.intact_at(path)
        || !exe.intact_at(&doc.executable)
        || std::time::Instant::now() >= deadline
    {
        return Err(DiscoveryError::SessionSelectionChanged);
    }
    Ok(TrustedSessionProfile {
        id: doc.id,
        version: doc.version,
        digest: profile_digest,
        identity: file_identity(&raw.metadata),
        captured_identity: CaptureIdentity::new(&raw.metadata, raw.mount_id),
        path: path.to_path_buf(),
        executable_digest,
        executable_identity: file_identity(&exe.metadata),
        executable_captured_identity: CaptureIdentity::new(&exe.metadata, exe.mount_id),
        executable: doc.executable,
        argv: doc.argv.into_iter().map(OsString::from).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_bound_to_bytes_and_explicit_domain() {
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let profile = digest(b"abc", DigestDomain::Profile);
        let executable = digest(b"abc", DigestDomain::Executable);
        assert_eq!(profile.bytes, expected);
        assert_eq!(executable.bytes, expected);
        assert_ne!(profile, executable);
        assert_ne!(profile.domain_separated, executable.domain_separated);
    }

    #[test]
    fn profile_lease_spans_executable_capture_and_rejects_break() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let executable = root.join("compositor");
        let profile = root.join("profile.json");
        std::fs::write(&executable, b"binary").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            &profile,
            format!(
                r#"{{"version":1,"id":"p","executable":"{}","argv":["{}"]}}"#,
                executable.display(),
                executable.display()
            ),
        )
        .unwrap();
        let read = |break_profile, replace_profile| {
            read_inner(
                &profile,
                |path, max, is_exe, deadline| {
                    if is_exe && break_profile {
                        assert!(std::fs::OpenOptions::new()
                            .write(true)
                            .custom_flags(libc::O_NONBLOCK)
                            .open(&profile)
                            .is_err());
                    }
                    if is_exe && replace_profile {
                        std::fs::rename(&profile, root.join("old-profile.json")).unwrap();
                        std::fs::write(&profile, b"replacement").unwrap();
                    }
                    super::super::super::profile_file::capture_strict_test(
                        root,
                        path,
                        max,
                        is_exe,
                        deadline,
                        || {},
                    )
                },
                std::time::Instant::now() + super::super::super::profile_budget::TIME_LIMIT,
            )
        };
        assert!(read(false, false).is_ok());
        assert!(read(true, false).is_err());
        assert!(read(false, true).is_err());
    }
}
