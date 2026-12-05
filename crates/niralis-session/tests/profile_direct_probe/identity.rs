fn build_marker_elf(dir: &Path, name: &str, byte: char) -> PathBuf {
    let source = dir.join(format!("{name}.c"));
    let binary = dir.join(name);
    let program = format!(r#"#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {{
    if (argc < 3) return 2;
    int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 3;
    if (write(fd, "{byte}", 1) != 1) return 4;
    close(fd); sleep(5); return 0;
}}
"#);
    std::fs::write(&source, program).unwrap();
    let status = std::process::Command::new("cc").arg(&source).arg("-o").arg(&binary).status().expect("fixture C compiler");
    assert!(status.success(), "fixture ELF compilation failed");
    binary
}

#[test]
fn verity_pinned_fd_survives_rename_and_refuses_in_place_mutation_in_fixture() {
    let root = tempfile::Builder::new().prefix("i1c-inode-").tempdir_in(workspace_target_debug()).unwrap();
    let path = build_marker_elf(root.path(), "selected", 'A');
    let replacement = build_marker_elf(root.path(), "replacement", 'B');
    let file = std::fs::File::open(&path).unwrap();
    let arg = FsVerityEnableArg { version: 1, hash_algorithm: 1, block_size: 4096, salt_size: 0,
        salt_ptr: 0, sig_size: 0, reserved1: 0, sig_ptr: 0, reserved2: [0; 11] };
    let writer = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let length = writer.metadata().unwrap().len() as usize;
    let mapping = unsafe { libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED, writer.as_raw_fd(), 0) };
    assert_ne!(mapping, libc::MAP_FAILED, "fixture writable mapping");
    drop(writer);
    assert_eq!(unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_ENABLE_VERITY, &arg) }, -1,
        "verity must not enable while writable mapping exists");
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ETXTBSY));
    assert_eq!(unsafe { libc::munmap(mapping, length) }, 0);
    assert_eq!(unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_ENABLE_VERITY, &arg) }, 0,
        "fixture fs-verity enable failed: {}", std::io::Error::last_os_error());
    let protected = VerifiedExecutable::measure(file).unwrap();
    let digest = *protected.verity_digest();
    let content_digest: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(std::fs::read(&path).unwrap()).into()
    };
    assert_ne!(digest, content_digest, "verity measure and content hash use different domains");
    let fd: OwnedFd = protected.into_file().into();
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
    let write_err = std::fs::OpenOptions::new().write(true).open(&path).unwrap_err();
    assert_eq!(write_err.raw_os_error(), Some(libc::EPERM));
    let truncate_err = std::fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap_err();
    assert_eq!(truncate_err.raw_os_error(), Some(libc::EPERM));
    std::fs::rename(&path, root.path().join("original-pinned")).unwrap();
    std::fs::rename(&replacement, &path).unwrap();
    let marker = root.path().join("which-executable");
    let launcher = setup_launcher(root.path(), true);
    let (req, mut plan, conn) = build_profile_request(&path, st.st_dev, st.st_ino);
    let marker_arg = marker.to_str().unwrap().as_bytes().to_vec();
    plan.argv.push(marker_arg.clone());
    plan.trusted_profile.as_mut().unwrap().argv.push(marker_arg);
    let executable = VerifiedExecutable::measure(std::fs::File::from(fd)).unwrap();
    assert_eq!(*executable.verity_digest(), digest);
    let id = AttemptCancelIdentity::new(1, 1).unwrap();
    let (cancel, _) = AttemptCancelState::new(id);
    let operation = next_cancel_operation_id();
    cancel.begin_operation(operation).unwrap();
    cancel.complete_verified_executable_capture(operation, executable).unwrap();
    launcher.fixture_start_pam_session_with_cancel(req, plan, SessionExecPlanMode::TrustedProfile,
        "fixture".into(), WorkerSecret::new("fixture".into()), Some(conn), 1, cancel).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(2);
    while !marker.exists() {
        assert!(std::time::Instant::now() < until, "pinned ELF did not produce its marker");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(std::fs::read(marker).unwrap(), b"A", "replacement ELF must never execute");
}
